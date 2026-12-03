//! Auxiliary schema and explicit attribute grants on existing directory identities.
//!
//! Extension values never participate in identity, credentials or built-in roles.
//! Every data projection and mutation shares the same live grant evaluator.
mod permissions;
mod schema;
use crate::{
    api::AppState,
    auth::{Access, Operator},
    error::ApiError,
    groups, sql,
};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value)
        .map_err(|_| ApiError::Invalid("invalid custom definition or extension data"))
}
struct Registry {
    kind: &'static str,
    role: &'static str,
    limit: i64,
}
/// Configure each fixed catalog with its own administration capability.
pub fn configure(routes: &mut web::ServiceConfig) {
    for (path, kind, role, limit) in [
        ("/schema/attributes", "attribute", "idm_schema_admins", 256),
        ("/schema/classes", "class", "idm_schema_admins", 64),
        (
            "/system/access-controls",
            "profile",
            "idm_access_control_admins",
            128,
        ),
    ] {
        routes.service(
            web::scope(path)
                .app_data(web::Data::new(Registry { kind, role, limit }))
                .route("", web::get().to(list))
                .route("", web::post().to(create))
                .route("/{name}", web::get().to(get))
                .route("/{name}", web::put().to(replace))
                .route("/{name}", web::delete().to(remove)),
        );
    }
    routes
        .route("/entries/{id}/extensions", web::get().to(read_entry))
        .route("/entries/{id}/extensions", web::patch().to(patch_entry));
}
/// Resolve current authority; schema readers may inspect definitions, never values.
async fn authorize<C: ConnectionTrait>(
    db: &C,
    actor: &Operator,
    registry: &Registry,
    write: bool,
) -> Result<Access, ApiError> {
    let access = actor.access(db).await?;
    if write {
        access.write(registry.role)?;
    } else if registry.kind == "profile" && !access.has(registry.role) {
        return Err(ApiError::Forbidden);
    }
    Ok(access)
}
async fn definition<C: ConnectionTrait>(db: &C, kind: &str, name: &str) -> Result<Value, ApiError> {
    sql::one(db,"SELECT jsonb_build_object('uuid',id,'name',name,'revision',revision,'config',config) AS value FROM custom_definition WHERE kind=$1 AND name=$2 AND deleted_at IS NULL",vec![kind.into(),name.into()]).await?.ok_or(ApiError::NotFound)?.try_get("","value").map_err(Into::into)
}
async fn list(
    actor: Operator,
    state: web::Data<AppState>,
    registry: web::Data<Registry>,
) -> Result<HttpResponse, ApiError> {
    authorize(&state.db, &actor, &registry, false).await?;
    let mut items = Vec::new();
    for row in sql::all(&state.db,"SELECT jsonb_build_object('uuid',id,'name',name,'revision',revision,'config',config) AS value FROM custom_definition WHERE kind=$1 AND deleted_at IS NULL ORDER BY name",vec![registry.kind.into()]).await? {items.push(row.try_get::<Value>("","value")?);}
    Ok(HttpResponse::Ok().json(items))
}
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    registry: web::Data<Registry>,
    name: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    authorize(&state.db, &actor, &registry, false).await?;
    Ok(HttpResponse::Ok().json(definition(&state.db, registry.kind, &name).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    config: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replace {
    revision: i64,
    config: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}
/// Prospective schema changes validate retained values, including recycled entries.
async fn validate(
    tx: &DatabaseTransaction,
    kind: &str,
    name: &str,
    value: Value,
) -> Result<(), ApiError> {
    let mut catalog = schema::Catalog::load(tx).await?;
    if kind == "profile" {
        return decode::<permissions::Profile>(value)?
            .validate(tx, &catalog)
            .await;
    }
    catalog.validate_definition(kind, name, value)?;
    let filter = if kind == "attribute" {
        "x.attributes ? $1"
    } else {
        "x.classes ? $1"
    };
    for row in sql::all(tx,&format!("SELECT e.kind,x.classes,x.attributes FROM entry_extension x JOIN directory_entry e ON e.id=x.entry_id WHERE {filter}"),vec![name.into()]).await? {
        catalog.validate_entry(schema::Kind::from_name(&row.try_get::<String>("","kind")?)?,&decode(row.try_get("","classes")?)?,&decode(row.try_get("","attributes")?)?)?;
    }
    Ok(())
}
async fn audit<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    actor: &str,
    action: &str,
    revision: i64,
) -> Result<(), ApiError> {
    sql::exec(
        db,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,$5)",
        vec![
            Uuid::new_v4().into(),
            id.into(),
            actor.into(),
            format!("extension.{action}").into(),
            revision.into(),
        ],
    )
    .await?;
    Ok(())
}
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    registry: web::Data<Registry>,
    input: web::Json<Create>,
) -> Result<HttpResponse, ApiError> {
    schema::name(&input.name)?;
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = authorize(&tx, &actor, &registry, true).await?;
    let count: i64 = sql::one(
        &tx,
        "SELECT count(*) AS count FROM custom_definition WHERE kind=$1 AND deleted_at IS NULL",
        vec![registry.kind.into()],
    )
    .await?
    .ok_or(ApiError::Unavailable)?
    .try_get("", "count")?;
    if count >= registry.limit {
        return Err(ApiError::Invalid("custom definition limit reached"));
    }
    validate(&tx, registry.kind, &input.name, input.config.clone()).await?;
    let id = Uuid::new_v4();
    sql::exec(
        &tx,
        "INSERT INTO custom_definition(id,kind,name,config) VALUES($1,$2,$3,$4)",
        vec![
            id.into(),
            registry.kind.into(),
            input.name.clone().into(),
            input.config.clone().into(),
        ],
    )
    .await?;
    audit(&tx, id, &access.actor(), "definition.create", 1).await?;
    let value = definition(&tx, registry.kind, &input.name).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(value))
}
async fn replace(
    actor: Operator,
    state: web::Data<AppState>,
    registry: web::Data<Registry>,
    name: web::Path<String>,
    input: web::Json<Replace>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = authorize(&tx, &actor, &registry, true).await?;
    let old = definition(&tx, registry.kind, &name).await?;
    if old["revision"].as_i64() != Some(input.revision) {
        return Err(ApiError::Conflict);
    }
    validate(&tx, registry.kind, &name, input.config.clone()).await?;
    let id: Uuid = decode(old["uuid"].clone())?;
    sql::exec(
        &tx,
        "UPDATE custom_definition SET config=$2,revision=revision+1 WHERE id=$1",
        vec![id.into(), input.config.clone().into()],
    )
    .await?;
    audit(
        &tx,
        id,
        &access.actor(),
        "definition.replace",
        input.revision + 1,
    )
    .await?;
    let value = definition(&tx, registry.kind, &name).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(value))
}
async fn remove(
    actor: Operator,
    state: web::Data<AppState>,
    registry: web::Data<Registry>,
    name: web::Path<String>,
    input: web::Query<Revision>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    groups::lock_graph(&tx).await?;
    let access = authorize(&tx, &actor, &registry, true).await?;
    let old = definition(&tx, registry.kind, &name).await?;
    if old["revision"].as_i64() != Some(input.revision) {
        return Err(ApiError::Conflict);
    }
    let in_use=match registry.kind {
        "attribute"=>sql::one(&tx,"SELECT id FROM custom_definition WHERE deleted_at IS NULL AND ((kind='class' AND config->'attributes' ? $1) OR (kind='profile' AND (config->'read' ? $1 OR config->'write' ? $1))) LIMIT 1",vec![name.to_string().into()]).await?.is_some(),
        "class"=>sql::one(&tx,"SELECT entry_id FROM entry_extension WHERE classes ? $1 LIMIT 1",vec![name.to_string().into()]).await?.is_some(),
        _=>false,
    };
    if in_use {
        return Err(ApiError::Invalid(
            "remove dependent classes, profiles or values before deleting this definition",
        ));
    }
    let id: Uuid = decode(old["uuid"].clone())?;
    sql::exec(
        &tx,
        "UPDATE custom_definition SET deleted_at=clock_timestamp(),revision=revision+1 WHERE id=$1",
        vec![id.into()],
    )
    .await?;
    audit(
        &tx,
        id,
        &access.actor(),
        "definition.delete",
        input.revision + 1,
    )
    .await?;
    tx.commit().await?;
    Ok(HttpResponse::NoContent().finish())
}
/// Shared shape: defaults represent an entry with no extensions, not a persisted row.
#[derive(Default)]
struct Entry {
    revision: i64,
    classes: BTreeSet<String>,
    attributes: BTreeMap<String, Value>,
}
async fn entry<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(schema::Kind, Entry), ApiError> {
    let live = sql::one(
        db,
        "SELECT kind FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let kind = schema::Kind::from_name(&live.try_get::<String>("", "kind")?)?;
    let value = match sql::one(
        db,
        "SELECT revision,classes,attributes FROM entry_extension WHERE entry_id=$1",
        vec![id.into()],
    )
    .await?
    {
        Some(row) => Entry {
            revision: row.try_get("", "revision")?,
            classes: decode(row.try_get("", "classes")?)?,
            attributes: decode(row.try_get("", "attributes")?)?,
        },
        None => Entry::default(),
    };
    Ok((kind, value))
}
/// Reject callers holding no grant on the entry before they contend for the graph lock.
/// Not authoritative: callers repeat the check under the lock.
async fn precheck(
    tx: &DatabaseTransaction,
    actor: &Operator,
    id: Uuid,
    write: bool,
) -> Result<(), ApiError> {
    let access = actor.access(tx).await?;
    if write && !access.writable {
        return Err(ApiError::Forbidden);
    }
    let (kind, _) = entry(tx, id).await?;
    let catalog = schema::Catalog::load(tx).await?;
    if !permissions::grants(tx, &access, id, kind, &catalog)
        .await?
        .any()
    {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}
async fn read_entry(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    precheck(&tx, &actor, *id, false).await?;
    // Share serialization with writes so the projection cannot mix an old grant
    // with values committed after that grant was withdrawn. Readers share the lock.
    groups::lock_graph_shared(&tx).await?;
    let access = actor.access(&tx).await?;
    let (kind, value) = entry(&tx, *id).await?;
    let catalog = schema::Catalog::load(&tx).await?;
    let grants = permissions::grants(&tx, &access, *id, kind, &catalog).await?;
    if !grants.any() {
        return Err(ApiError::Forbidden);
    }
    let result = grants.view(*id, value.revision, &value.classes, &value.attributes);
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    revision: i64,
    classes: Option<BTreeSet<String>>,
    #[serde(default)]
    attributes: BTreeMap<String, Value>,
}
/// Attributes a class change drops must be readable and writable by the caller, and
/// newly required ones readable; otherwise validation would act as an existence oracle.
fn class_change_visible(
    catalog: &schema::Catalog,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
    grants: &permissions::Grants,
) -> bool {
    let collect = |classes: &BTreeSet<String>| {
        let mut allowed = BTreeSet::new();
        let mut required = BTreeSet::new();
        for class in classes.iter().filter_map(|name| catalog.classes.get(name)) {
            allowed.extend(class.attributes.iter().cloned());
            required.extend(class.required.iter().cloned());
        }
        (allowed, required)
    };
    let (old_allowed, old_required) = collect(old);
    let (new_allowed, new_required) = collect(new);
    old_allowed
        .difference(&new_allowed)
        .all(|name| grants.read.contains(name) && grants.write.contains(name))
        && new_required
            .difference(&old_required)
            .all(|name| grants.read.contains(name))
}
async fn patch_entry(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    input: web::Json<Patch>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    precheck(&tx, &actor, *id, true).await?;
    // Authorization is decided again under the lock; the precheck only keeps callers
    // without any grant from queueing on it.
    groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    if !access.writable {
        return Err(ApiError::Forbidden);
    }
    let (kind, mut value) = entry(&tx, *id).await?;
    let catalog = schema::Catalog::load(&tx).await?;
    let grants = permissions::grants(&tx, &access, *id, kind, &catalog).await?;
    if !grants.any()
        || input
            .attributes
            .keys()
            .any(|key| !grants.write.contains(key))
        || input
            .classes
            .as_ref()
            .is_some_and(|classes| *classes != value.classes && !grants.assign_classes)
    {
        return Err(ApiError::Forbidden);
    }
    if input.revision != value.revision {
        return Err(ApiError::Conflict);
    }
    if input.classes.is_none() && input.attributes.is_empty() {
        return Err(ApiError::Invalid("supply classes or attribute changes"));
    }
    if let Some(classes) = &input.classes {
        // Whether a class change validates may depend on stored values of attributes
        // the caller cannot see. Decide from definitions and grants alone, so a
        // rejection never reveals that a hidden value exists.
        if !class_change_visible(&catalog, &value.classes, classes, &grants) {
            return Err(ApiError::Forbidden);
        }
        value.classes = classes.clone();
    }
    for (name, item) in &input.attributes {
        if item.is_null() {
            value.attributes.remove(name);
        } else {
            value.attributes.insert(name.clone(), item.clone());
        }
    }
    catalog.validate_entry(kind, &value.classes, &value.attributes)?;
    value.revision = value.revision.checked_add(1).ok_or(ApiError::Conflict)?;
    sql::exec(&tx,"INSERT INTO entry_extension(entry_id,revision,classes,attributes) VALUES($1,$2,$3,$4) ON CONFLICT(entry_id) DO UPDATE SET revision=EXCLUDED.revision,classes=EXCLUDED.classes,attributes=EXCLUDED.attributes",vec![(*id).into(),value.revision.into(),json!(value.classes).into(),json!(value.attributes).into()]).await?;
    audit(&tx, *id, &access.actor(), "values.patch", value.revision).await?;
    let result = grants.view(*id, value.revision, &value.classes, &value.attributes);
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(result))
}

/// Add auxiliary classes to authenticated discovery without changing built-in schemas.
pub async fn inspect<C: ConnectionTrait>(db: &C) -> Result<BTreeMap<String, Value>, ApiError> {
    let catalog = schema::Catalog::load(db).await?;
    let mut result = BTreeMap::new();
    for (name, class) in &catalog.classes {
        let mut properties = BTreeMap::new();
        for attribute in &class.attributes {
            let definition = catalog
                .attributes
                .get(attribute)
                .ok_or(ApiError::Unavailable)?;
            let scalar = match definition.syntax {
                schema::Syntax::String => {
                    json!({"type":"string","maxLength":definition.max_length})
                }
                schema::Syntax::Integer => {
                    json!({"type":"integer","minimum":i64::MIN,"maximum":i64::MAX})
                }
                schema::Syntax::Boolean => json!({"type":"boolean"}),
                schema::Syntax::Uuid => json!({"type":"string","format":"uuid"}),
            };
            let mut value = if definition.multivalue {
                json!({"type":"array","items":scalar,"minItems":1,"maxItems":definition.max_items,"uniqueItems":true})
            } else {
                scalar
            };
            value["description"] = json!(definition.description);
            properties.insert(attribute.clone(), value);
        }
        result.insert(name.clone(),json!({"type":"object","additionalProperties":false,"description":class.description,"properties":properties,"required":class.required,"x-dgp-base":class.base,"x-dgp-auxiliary":true}));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn class_changes_depend_only_on_visible_attributes() {
        let class = |attributes: &[&str], required: &[&str]| schema::Class {
            description: String::new(),
            base: schema::Kind::Person,
            attributes: names(attributes),
            required: names(required),
        };
        let catalog = schema::Catalog {
            attributes: BTreeMap::new(),
            classes: [
                ("employee".to_owned(), class(&["team", "cost"], &["team"])),
                ("badge".to_owned(), class(&["team", "cost"], &["cost"])),
            ]
            .into(),
        };
        let grants = |read: &[&str], write: &[&str]| permissions::Grants {
            read: names(read),
            write: names(write),
            assign_classes: true,
        };
        let (with, without) = (names(&["employee"]), names(&[]));
        let partial = grants(&["team"], &["team"]);
        let full = grants(&["team", "cost"], &["team", "cost"]);
        assert!(!class_change_visible(&catalog, &with, &without, &partial));
        assert!(class_change_visible(&catalog, &with, &without, &full));
        assert!(class_change_visible(&catalog, &without, &with, &partial));
        // A newly required hidden attribute could already be stored.
        assert!(!class_change_visible(
            &catalog,
            &with,
            &names(&["badge"]),
            &partial
        ));
        assert!(class_change_visible(
            &catalog,
            &with,
            &names(&["employee", "badge"]),
            &full
        ));
        assert!(class_change_visible(&catalog, &with, &with, &partial));
    }
}
