//! Bounded, credential-free directory assertions at startup and explicit reload.
use crate::{api::AppState, auth::Operator, domain::EntrySelector, error::ApiError, groups, sql};
use sea_orm::{DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Bind reload to an operator-configured path; the request cannot select a file.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes.route("/system/entries/reload", web::post().to(reload));
}
async fn reload(actor: Operator, state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    actor.access(&state.db).await?.write("system_admins")?;
    // Recheck the actor inside each file transaction, including unchanged files.
    let count = apply(&state, Some(&actor)).await?;
    Ok(HttpResponse::Ok().json(json!({"applied":count})))
}
/// Read DGP's additional setting without changing Tunnelbana's configuration schema.
pub fn configured_path(config_path: &str) -> anyhow::Result<PathBuf> {
    #[derive(Deserialize)]
    struct Settings {
        migration_path: Option<PathBuf>,
    }
    let settings: Settings = toml::from_str(&std::fs::read_to_string(config_path)?)?;
    let path = std::env::var_os("DGP_MIGRATION_PATH")
        .map(PathBuf::from)
        .or(settings.migration_path)
        .unwrap_or_else(|| PathBuf::from("/data/migrations.d"));
    Ok(if path.is_absolute() {
        path
    } else {
        Path::new(config_path)
            .parent()
            .unwrap_or(Path::new("."))
            .join(path)
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    id: Uuid,
    assertions: Vec<Assertion>,
}
#[derive(Deserialize)]
struct Assertion {
    state: String,
    id: Uuid,
    #[serde(default)]
    class: Option<Vec<String>>,
    #[serde(flatten)]
    attributes: BTreeMap<String, Value>,
}
struct File {
    name: String,
    digest: String,
    document: Document,
}
fn valid_filename(name: &str) -> bool {
    let Some(stem) = name
        .strip_suffix(".json")
        .or_else(|| name.strip_suffix(".hjson"))
    else {
        return false;
    };
    let Some((number, label)) = stem.split_once('-') else {
        return false;
    };
    !number.is_empty()
        && number.bytes().all(|c| c.is_ascii_digit())
        && !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
/// Parse the full ordered file set before applying any document.
fn read(path: &Path) -> Result<Vec<File>, ApiError> {
    if !path.exists() && path == Path::new("/data/migrations.d") {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let mut ids = BTreeSet::new();
    let mut total = 0_u64;
    for entry in std::fs::read_dir(path)
        .map_err(|_| ApiError::Invalid("entry migration directory is unavailable"))?
    {
        let entry = entry.map_err(|_| ApiError::Invalid("cannot read migration directory"))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !valid_filename(&name) {
            continue;
        }
        let metadata = entry
            .metadata()
            .map_err(|_| ApiError::Invalid("cannot read migration metadata"))?;
        if entry
            .file_type()
            .map_err(|_| ApiError::Invalid("cannot inspect migration"))?
            .is_symlink()
            || !metadata.is_file()
            || metadata.len() > 2 * 1024 * 1024
        {
            return Err(ApiError::Invalid(
                "migration must be a regular file of at most 2 MiB",
            ));
        }
        total += metadata.len();
        if total > 32 * 1024 * 1024 {
            return Err(ApiError::Invalid("migration files exceed 32 MiB"));
        }
        let text = std::fs::read_to_string(entry.path())
            .map_err(|_| ApiError::Invalid("cannot read migration file"))?;
        let document: Document = if name.ends_with(".hjson") {
            deser_hjson::from_str(&text)
                .map_err(|_| ApiError::Invalid("invalid Hjson migration"))?
        } else {
            serde_json::from_str(&text).map_err(|_| ApiError::Invalid("invalid JSON migration"))?
        };
        if !ids.insert(document.id) || document.assertions.len() > 1000 || files.len() >= 1000 {
            return Err(ApiError::Invalid(
                "duplicate migration id or migration bounds exceeded",
            ));
        }
        files.push(File {
            name,
            digest: crate::security::token_hash(&text),
            document,
        });
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}
/// Apply each changed document atomically; an unchanged hash preserves later manual edits.
pub async fn apply(state: &AppState, actor: Option<&Operator>) -> Result<usize, ApiError> {
    let path = state.migration_path.clone();
    let files = tokio::task::spawn_blocking(move || read(&path))
        .await
        .map_err(|_| ApiError::Unavailable)??;
    let mut count = 0;
    for file in files {
        let tx = state.db.begin().await?;
        groups::lock_graph(&tx).await?;
        if let Some(actor) = actor {
            actor.access(&tx).await?.write("system_admins")?;
        }
        if sql::one(
            &tx,
            "SELECT id FROM entry_migration WHERE id=$1 AND digest=$2",
            vec![file.document.id.into(), file.digest.clone().into()],
        )
        .await?
        .is_some()
        {
            tx.commit().await?;
            continue;
        }
        let mut ids = BTreeSet::new();
        for assertion in &file.document.assertions {
            if !ids.insert(assertion.id) {
                return Err(ApiError::Invalid("duplicate entry assertion"));
            }
            validate_assertion(assertion)?;
        }
        let mut members = Vec::new();
        let mut late = Vec::new();
        // Create metadata first. Service owners must already exist, so services and
        // OAuth clients form a second pass after the person/group namespace exists.
        for assertion in &file.document.assertions {
            if assertion.state == "absent" {
                continue;
            }
            let kind = kind(&tx, assertion).await?;
            if matches!(kind.as_str(), "service" | "oauth2") {
                late.push((assertion, kind));
                continue;
            }
            apply_directory(&tx, state, assertion, &kind, &mut members).await?;
        }
        for (assertion, kind) in late {
            if kind == "oauth2" {
                crate::oidc::assert_entry(&tx, state, assertion.id, &assertion.attributes).await?;
            } else {
                apply_service(&tx, state, assertion).await?;
            }
        }
        for assertion in &file.document.assertions {
            if assertion.state == "present" && kind(&tx, assertion).await? == "group" {
                group_extras(&tx, assertion).await?;
            }
        }
        // Remove all replaced edges first. Otherwise a valid edge reversal can
        // look cyclic halfway through the batch even though its final graph is not.
        for (id, _) in &members {
            sql::exec(
                &tx,
                "DELETE FROM group_member WHERE group_id=$1",
                vec![(*id).into()],
            )
            .await?;
        }
        for (id, references) in members {
            let mut resolved = Vec::new();
            for reference in references {
                resolved.push(resolve(&tx, &reference).await?);
            }
            crate::sync::replace_members(&tx, id, resolved).await?;
        }
        for assertion in &file.document.assertions {
            if assertion.state == "absent" {
                remove(&tx, assertion.id).await?;
            }
        }
        sql::exec(&tx,"INSERT INTO entry_migration(id,digest,filename) VALUES($1,$2,$3) ON CONFLICT(id) DO UPDATE SET digest=EXCLUDED.digest,filename=EXCLUDED.filename,applied_at=now()",vec![file.document.id.into(),file.digest.into(),file.name.clone().into()]).await?;
        crate::system::audit(&tx, "declarative", "entries.reconciled").await?;
        tx.commit().await?;
        tracing::info!(migration=%file.document.id, file=%file.name, "Entry assertions applied");
        count += 1;
    }
    Ok(count)
}
fn validate_assertion(assertion: &Assertion) -> Result<(), ApiError> {
    if !["present", "absent"].contains(&assertion.state.as_str())
        || (assertion.state == "absent"
            && (!assertion.attributes.is_empty() || assertion.class.is_some()))
    {
        return Err(ApiError::Invalid(
            "invalid assertion state or absent attributes",
        ));
    }
    // Fail on every unrecognized field, including credentials hidden in unused classes.
    let allowed = [
        "name",
        "displayname",
        "display_name",
        "legal_name",
        "mail",
        "valid_from",
        "expires_at",
        "description",
        "member",
        "entry_managed_by",
        "policy",
        "config",
    ];
    if assertion
        .attributes
        .keys()
        .any(|key| !allowed.contains(&key.as_str()))
        || (assertion.attributes.contains_key("displayname")
            && assertion.attributes.contains_key("display_name"))
    {
        return Err(ApiError::Invalid(
            "unsupported or credential-bearing assertion attribute",
        ));
    }
    Ok(())
}
async fn kind(tx: &DatabaseTransaction, assertion: &Assertion) -> Result<String, ApiError> {
    let existing = sql::one(
        tx,
        "SELECT kind FROM directory_entry WHERE id=$1",
        vec![assertion.id.into()],
    )
    .await?
    .map(|r| r.try_get::<String>("", "kind"))
    .transpose()?;
    let oauth = sql::one(
        tx,
        "SELECT id FROM oauth_client WHERE id=$1",
        vec![assertion.id.into()],
    )
    .await?
    .is_some();
    if existing.is_some() && oauth {
        return Err(ApiError::Conflict);
    }
    let inferred = existing.or_else(|| oauth.then(|| "oauth2".into()));
    let selected = if let Some(classes) = &assertion.class {
        let classes = classes.iter().map(String::as_str).collect::<BTreeSet<_>>();
        if classes.len() != assertion.class.as_ref().map(Vec::len).unwrap_or(0) {
            return Err(ApiError::Invalid("duplicate entry class"));
        }
        match classes.into_iter().collect::<Vec<_>>().as_slice() {
            ["account", "person"] | ["person"] => "person",
            ["group"] => "group",
            ["account", "service_account"] | ["service_account"] => "service",
            ["oauth2"] => "oauth2",
            _ => return Err(ApiError::Invalid("unsupported entry classes")),
        }
        .to_owned()
    } else {
        inferred
            .clone()
            .ok_or(ApiError::Invalid("new entries require class"))?
    };
    if inferred.is_some_and(|kind| kind != selected) {
        return Err(ApiError::Conflict);
    }
    Ok(selected)
}
/// Resolve references against the live canonical namespace only.
pub(crate) async fn resolve(tx: &DatabaseTransaction, value: &str) -> Result<Uuid, ApiError> {
    let (column, value) = EntrySelector::parse(value).bind("id", "name", None);
    let row = sql::one(
        tx,
        &format!("SELECT id FROM directory_entry WHERE deleted_at IS NULL AND {column}=$1"),
        vec![value],
    )
    .await?
    .ok_or(ApiError::Invalid("unresolved entry reference"))?;
    Ok(row.try_get("", "id")?)
}
async fn apply_directory(
    tx: &DatabaseTransaction,
    state: &AppState,
    assertion: &Assertion,
    kind: &str,
    members: &mut Vec<(Uuid, Vec<String>)>,
) -> Result<(), ApiError> {
    let mut attrs = json!(assertion.attributes);
    if let Some(name) = attrs
        .as_object_mut()
        .ok_or(ApiError::Unavailable)?
        .remove("displayname")
    {
        attrs["display_name"] = name;
    }
    let row = sql::one(
        tx,
        "SELECT id FROM directory_entry WHERE id=$1",
        vec![assertion.id.into()],
    )
    .await?;
    if kind == "group" {
        attrs
            .as_object_mut()
            .ok_or(ApiError::Unavailable)?
            .remove("policy");
        attrs
            .as_object_mut()
            .ok_or(ApiError::Unavailable)?
            .remove("entry_managed_by");
        let builtin = sql::one(
            tx,
            "SELECT name,description,mail FROM directory_group WHERE id=$1 AND builtin",
            vec![assertion.id.into()],
        )
        .await?;
        if let Some(builtin) = builtin {
            let name: String = builtin.try_get("", "name")?;
            if attrs.get("name").is_some_and(|v| v != &json!(name))
                || attrs
                    .as_object()
                    .ok_or(ApiError::Unavailable)?
                    .keys()
                    .any(|k| !["name", "member", "description", "mail"].contains(&k.as_str()))
            {
                return Err(ApiError::Forbidden);
            }
            if let Some(value) = attrs.get("member") {
                if ["idm_all_persons", "idm_all_accounts"].contains(&name.as_str()) {
                    return Err(ApiError::Forbidden);
                }
                let refs = if value.is_null() {
                    Vec::new()
                } else {
                    serde_json::from_value(value.clone())
                        .map_err(|_| ApiError::Invalid("invalid members"))?
                };
                members.push((assertion.id, refs));
            }
            let description = match attrs.get("description") {
                Some(Value::Null) => String::new(),
                Some(value) => value
                    .as_str()
                    .ok_or(ApiError::Invalid("description must be text"))?
                    .to_owned(),
                None => builtin.try_get("", "description")?,
            };
            let mail = match attrs.get("mail") {
                Some(Value::Null) => Vec::new(),
                Some(value) => serde_json::from_value(value.clone())
                    .map_err(|_| ApiError::Invalid("invalid mail"))?,
                None => serde_json::from_value(builtin.try_get("", "mail")?)
                    .map_err(|_| ApiError::Unavailable)?,
            };
            let (_, mail) = groups::validate_details(name, &description, mail, true)?;
            sql::exec(
                tx,
                "UPDATE directory_group SET description=$2,mail=$3,revision=revision+1,updated_at=now() WHERE id=$1",
                vec![assertion.id.into(), description.into(), json!(mail).into()],
            )
            .await?;
            return Ok(());
        }
    }
    crate::sync::apply_entry(
        tx,
        state,
        assertion.id,
        kind,
        attrs,
        &BTreeSet::new(),
        row.is_none(),
        members,
    )
    .await
}
async fn group_extras(tx: &DatabaseTransaction, assertion: &Assertion) -> Result<(), ApiError> {
    if let Some(value) = assertion.attributes.get("policy") {
        let value = if value.is_null() {
            None
        } else {
            let policy: crate::policy::Policy = serde_json::from_value(value.clone())
                .map_err(|_| ApiError::Invalid("invalid account policy"))?;
            policy.validate()?;
            Some(json!(policy))
        };
        sql::exec(
            tx,
            "UPDATE directory_group SET policy=$2 WHERE id=$1",
            vec![assertion.id.into(), value.into()],
        )
        .await?;
    }
    if let Some(value) = assertion.attributes.get("entry_managed_by") {
        let value = if value.is_null() {
            None
        } else {
            Some(
                resolve(
                    tx,
                    value
                        .as_str()
                        .ok_or(ApiError::Invalid("manager must be a reference"))?,
                )
                .await?,
            )
        };
        sql::exec(
            tx,
            "UPDATE directory_group SET entry_managed_by=$2 WHERE id=$1",
            vec![assertion.id.into(), value.into()],
        )
        .await?;
    }
    Ok(())
}
async fn apply_service(
    tx: &DatabaseTransaction,
    state: &AppState,
    assertion: &Assertion,
) -> Result<(), ApiError> {
    let existing = sql::one(
        tx,
        "SELECT to_jsonb(s) AS value FROM service_account s WHERE id=$1",
        vec![assertion.id.into()],
    )
    .await?;
    let new = existing.is_none();
    let mut value = existing
        .map(|r| r.try_get::<Value>("", "value"))
        .transpose()?
        .unwrap_or_else(|| json!({"mail":[],"valid_from":null,"expires_at":null}));
    if !value["deleted_at"].is_null() {
        return Err(ApiError::Conflict);
    }
    for (key, attribute) in &assertion.attributes {
        if ![
            "name",
            "displayname",
            "display_name",
            "mail",
            "valid_from",
            "expires_at",
            "entry_managed_by",
        ]
        .contains(&key.as_str())
        {
            return Err(ApiError::Invalid("unsupported service attribute"));
        }
        value[if key == "displayname" {
            "display_name"
        } else {
            key
        }] = attribute.clone();
    }
    if value["mail"].is_null() {
        value["mail"] = json!([]);
    }
    let input:crate::domain::PersonInput=serde_json::from_value(json!({"name":value["name"],"display_name":value["display_name"],"mail":value["mail"],"valid_from":value["valid_from"],"expires_at":value["expires_at"]})).map_err(|_|ApiError::Invalid("invalid service assertion"))?;
    let input = input.validate()?;
    let owner = resolve(
        tx,
        value["entry_managed_by"]
            .as_str()
            .ok_or(ApiError::Invalid("service requires an owner"))?,
    )
    .await?;
    crate::system::reserve(tx, &state.secrets, assertion.id, &input.name).await?;
    sql::exec(tx,if new{"INSERT INTO service_account(id,name,display_name,mail,valid_from,expires_at,entry_managed_by) VALUES($1,$2,$3,$4,$5,$6,$7)"}else{"UPDATE service_account SET name=$2,display_name=$3,mail=$4,valid_from=$5,expires_at=$6,entry_managed_by=$7,revision=revision+1,updated_at=now() WHERE id=$1"},vec![assertion.id.into(),input.name.into(),input.display_name.into(),json!(input.mail).into(),input.valid_from.into(),input.expires_at.into(),owner.into()]).await?;
    sql::exec(tx,"INSERT INTO directory_audit(id,entry_id,actor,action,revision) SELECT $1,id,'declarative','service.assert',revision FROM service_account WHERE id=$2",vec![Uuid::new_v4().into(),assertion.id.into()]).await?;
    Ok(())
}
async fn remove(tx: &DatabaseTransaction, id: Uuid) -> Result<(), ApiError> {
    if sql::exec(tx,"UPDATE service_account SET deleted_at=now(),revision=revision+1,updated_at=now() WHERE id=$1 AND deleted_at IS NULL",vec![id.into()]).await?.rows_affected()>0{return Ok(());}
    if sql::exec(tx,"UPDATE oauth_client SET deleted_at=now(),revision=revision+1 WHERE id=$1 AND deleted_at IS NULL",vec![id.into()]).await?.rows_affected()>0{return Ok(());}
    crate::sync::remove(tx, id).await
}
