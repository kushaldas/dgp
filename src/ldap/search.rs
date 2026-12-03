//! One authorized projection supplies search, filters and compare alike.
use super::identity::{self, Identity};
use crate::{api::AppState, auth::Access, error::ApiError, groups, sql};
use ldap3_proto::proto::*;
use sea_orm::{AccessMode, DatabaseTransaction, IsolationLevel, TransactionTrait};
use std::collections::BTreeMap;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// LDAP shares the HTTP database pool; bound concurrent directory work so
/// clients on 64 TLS connections cannot monopolize it.
static DB_WORK: Semaphore = Semaphore::const_new(8);
/// Anonymous binds need no credential, so their policy limits are capped further.
const ANONYMOUS_MAX_RESULTS: u32 = 100;
const ANONYMOUS_MAX_FILTER_TEST: u32 = 512;
/// Bound filter pushdown so a hostile filter cannot build an oversized statement.
const PUSHDOWN_DEPTH: usize = 8;
const PUSHDOWN_PARAMS: usize = 32;
/// Unix identity presence as used by the projected POSIX attributes.
const UNIX: &str = "EXISTS(SELECT 1 FROM unix_identity u WHERE u.entry_id=e.id)";
/// The projected display name, matching the `COALESCE` used by `entry`.
const DISPLAY: &str = "COALESCE((SELECT a.display_name FROM dgp_live_account a WHERE a.id=e.id LIMIT 1),(SELECT g.description FROM directory_group g WHERE g.id=e.id))";

/// Separate native and compatibility attributes only for wildcard selection.
struct Entry {
    dn: String,
    native: BTreeMap<String, Vec<String>>,
    mapped: BTreeMap<String, Vec<String>>,
}
impl Entry {
    fn new(dn: String) -> Self {
        Self {
            dn,
            native: BTreeMap::new(),
            mapped: BTreeMap::new(),
        }
    }
    fn put(&mut self, key: &str, values: Vec<String>) {
        if !values.is_empty() {
            self.native.insert(key.into(), values);
        }
    }
    fn alias(&mut self, key: &str, source: &str) {
        if let Some(values) = self.native.get(source) {
            self.mapped.insert(key.into(), values.clone());
        }
    }
    fn get(&self, key: &str) -> Option<&Vec<String>> {
        let key = key.to_ascii_lowercase();
        self.native.get(&key).or_else(|| self.mapped.get(&key))
    }
    fn project(self, request: &LdapSearchRequest) -> LdapSearchResultEntry {
        let attrs = request
            .attrs
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect::<Vec<_>>();
        let native_all = attrs.is_empty() || attrs.iter().any(|a| a == "*" || a == "+");
        let mapped_all = attrs.iter().any(|a| a == "+");
        let attributes = self
            .native
            .into_iter()
            .filter(|(k, _)| native_all || attrs.contains(k))
            .chain(
                self.mapped
                    .into_iter()
                    .filter(|(k, _)| mapped_all || attrs.contains(k)),
            )
            .map(|(atype, values)| LdapPartialAttribute {
                atype,
                vals: if request.typesonly {
                    vec![]
                } else {
                    values.into_iter().map(String::into_bytes).collect()
                },
            })
            .collect();
        LdapSearchResultEntry {
            dn: self.dn,
            attributes,
        }
    }
}
/// LDAP identifiers use the current domain SPN; account names are safe literal RDN values.
fn dn(name: &str, host: &str, base: &str) -> String {
    format!("spn={name}@{host},{base}")
}
/// Bound members and values before encoding so large group fanout cannot exhaust memory.
async fn entry(
    tx: &DatabaseTransaction,
    id: Uuid,
    host: &str,
    base: &str,
    access: Option<&Access>,
) -> Result<Entry, ApiError> {
    let pii = access.is_some_and(|a| a.pii(id));
    let mail = access.is_some_and(|a| a.mail(id));
    let row=sql::one(tx,"SELECT e.name,e.kind,COALESCE(a.display_name,g.description) AS display_name,CASE WHEN $2 THEN p.legal_name END AS legal_name,CASE WHEN $3 THEN COALESCE(a.mail,g.mail) END AS mail,u.gidnumber,u.shell,a.valid_from,a.expires_at,w.changed_at FROM directory_entry e LEFT JOIN dgp_live_account a ON a.id=e.id LEFT JOIN person p ON p.id=e.id LEFT JOIN directory_group g ON g.id=e.id LEFT JOIN unix_identity u ON u.entry_id=e.id LEFT JOIN unix_password w ON w.entry_id=e.id WHERE e.id=$1 AND e.deleted_at IS NULL",vec![id.into(),pii.into(),mail.into()]).await?.ok_or(ApiError::NotFound)?;
    let name: String = row.try_get("", "name")?;
    let kind: String = row.try_get("", "kind")?;
    let mut entry = Entry::new(dn(&name, host, base));
    entry.put("name", vec![name.clone()]);
    entry.put("spn", vec![format!("{name}@{host}")]);
    entry.put("uuid", vec![id.to_string()]);
    let mut classes = vec![kind.clone()];
    if kind != "group" {
        classes.push("account".into());
    }
    entry.put(
        "displayname",
        vec![row.try_get::<String>("", "display_name")?],
    );
    if let Some(legal) = row.try_get::<Option<String>>("", "legal_name")? {
        entry.put("legalname", vec![legal]);
    }
    if let Some(mail) = row.try_get::<Option<serde_json::Value>>("", "mail")? {
        entry.put(
            "mail",
            serde_json::from_value(mail).map_err(|_| ApiError::Unavailable)?,
        );
    }
    let memberships = groups::memberships(tx, id).await?;
    if memberships.len() > 512 {
        return Err(ApiError::Invalid("too many group memberships"));
    }
    entry.put(
        "memberof",
        memberships
            .into_iter()
            .map(|g| dn(&g.name, host, base))
            .collect(),
    );
    if kind == "group" {
        let members=sql::all(tx,"SELECT e.name FROM directory_edges m JOIN directory_entry e ON e.id=m.member_id WHERE m.group_id=$1 AND e.deleted_at IS NULL ORDER BY e.name LIMIT 513",vec![id.into()]).await?;
        if members.len() > 512 {
            return Err(ApiError::Invalid("too many group members"));
        }
        entry.put(
            "member",
            members
                .iter()
                .map(|r| r.try_get::<String>("", "name").map(|n| dn(&n, host, base)))
                .collect::<Result<Vec<_>, _>>()?,
        );
    } else {
        let now = chrono::Utc::now();
        let valid = row
            .try_get::<Option<chrono::DateTime<chrono::Utc>>>("", "valid_from")?
            .is_none_or(|t| t <= now)
            && row
                .try_get::<Option<chrono::DateTime<chrono::Utc>>>("", "expires_at")?
                .is_none_or(|t| t > now);
        if valid {
            entry.put(
                "ssh_publickey",
                crate::unix::keys(tx, id)
                    .await?
                    .iter()
                    .filter_map(|v| v["public_key"].as_str().map(str::to_owned))
                    .collect(),
            );
        }
    }
    if let Some(gid) = row.try_get::<Option<i64>>("", "gidnumber")? {
        classes.push(
            if kind == "group" {
                "posixgroup"
            } else {
                "posixaccount"
            }
            .into(),
        );
        entry.put("gidnumber", vec![gid.to_string()]);
        if kind != "group" {
            entry.put("uidnumber", vec![gid.to_string()]);
            entry.put("loginshell", vec![row.try_get::<String>("", "shell")?]);
            entry.put("homedirectory", vec![format!("/home/{id}")]);
        }
    }
    let mut changed = row.try_get::<Option<chrono::DateTime<chrono::Utc>>>("", "changed_at")?;
    if changed.is_none()
        && kind == "person"
        && groups::effective_policy(tx, id)
            .await?
            .allow_primary_cred_fallback
    {
        changed=sql::one(tx,"SELECT max(COALESCE(password_changed_at,created_at)) AS changed FROM credential WHERE person_id=$1 AND kind IN ('mfa','password') AND revoked_at IS NULL",vec![id.into()]).await?.map(|r|r.try_get::<Option<chrono::DateTime<chrono::Utc>>>("","changed")).transpose()?.flatten();
    }
    if let Some(changed) = changed {
        entry.put(
            "pwdchangedtime",
            vec![changed.format("%Y%m%d%H%M%SZ").to_string()],
        );
    }
    entry.put("class", classes);
    for (alias, source) in [
        ("cn", "displayname"),
        ("uid", "name"),
        ("entryuuid", "uuid"),
        ("objectclass", "class"),
        ("sshpublickey", "ssh_publickey"),
    ] {
        entry.alias(alias, source);
    }
    Ok(entry)
}
/// Normalize a search naming context and an optional direct child selector.
async fn context(
    tx: &DatabaseTransaction,
    base: &str,
    requested: &str,
) -> Result<(String, Option<String>), ApiError> {
    if requested.eq_ignore_ascii_case(base) {
        return Ok((base.into(), None));
    }
    let lower = requested.to_ascii_lowercase();
    let suffix = format!(",{}", base.to_ascii_lowercase());
    let relative = lower.strip_suffix(&suffix).ok_or(ApiError::NotFound)?;
    let parts = relative.split(',').collect::<Vec<_>>();
    let app = parts.last().and_then(|rdn| rdn.strip_prefix("app="));
    let context = if let Some(app) = app {
        sql::one(
            tx,
            "SELECT id FROM password_application WHERE name=$1 AND deleted_at IS NULL",
            vec![app.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?;
        format!("app={app},{base}")
    } else {
        base.into()
    };
    let selector = match (app, parts.len()) {
        (Some(_), 1) => None,
        (Some(_), 2) | (None, 1) => Some(parts[0].to_owned()),
        _ => return Err(ApiError::NotFound),
    };
    Ok((context, selector))
}
/// Literal account matching accepts name, UUID and current-domain SPN aliases.
async fn select(tx: &DatabaseTransaction, selector: &str, host: &str) -> Result<Uuid, ApiError> {
    let value = selector.split_once('=').map_or(selector, |(_, v)| v);
    let value = if let Some((name, domain)) = value.split_once('@') {
        if !domain.eq_ignore_ascii_case(host) {
            return Err(ApiError::NotFound);
        }
        name
    } else {
        value
    };
    let value = value.to_ascii_lowercase();
    let (column, value) = crate::domain::EntrySelector::parse(&value).bind("id", "name", None);
    sql::one(
        tx,
        &format!("SELECT id FROM directory_entry WHERE {column}=$1 AND deleted_at IS NULL"),
        vec![value],
    )
    .await?
    .ok_or(ApiError::NotFound)?
    .try_get("", "id")
    .map_err(Into::into)
}
/// Missing known attributes compare false; unrecognized schema is undefined.
fn known(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "name"
            | "spn"
            | "uuid"
            | "class"
            | "displayname"
            | "legalname"
            | "mail"
            | "memberof"
            | "member"
            | "ssh_publickey"
            | "gidnumber"
            | "uidnumber"
            | "loginshell"
            | "homedirectory"
            | "pwdchangedtime"
            | "cn"
            | "uid"
            | "entryuuid"
            | "objectclass"
            | "sshpublickey"
            | "namingcontexts"
            | "supportedldapversion"
            | "supportedextension"
            | "vendorname"
    )
}
/// Bind a pushdown value; `None` leaves `params` unchanged and disables narrowing.
fn bind(params: &mut Vec<String>, value: String) -> Option<String> {
    if params.len() >= PUSHDOWN_PARAMS || value.contains('\0') {
        return None;
    }
    params.push(value);
    // `$1` is the row limit.
    Some(format!("${}::text", params.len() + 1))
}
/// Escape LIKE metacharacters using PostgreSQL's default backslash escape.
fn like_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}
/// Derive a SQL condition on `directory_entry e` that every entry for which
/// `filter` evaluates to TRUE must satisfy. `None` means no narrowing; the full
/// filter is still evaluated in memory, so this only skips entry construction.
/// A `None` result never leaves new values in `params`.
fn pushdown(filter: &LdapFilter, params: &mut Vec<String>, depth: usize) -> Option<String> {
    if depth > PUSHDOWN_DEPTH {
        return None;
    }
    match filter {
        LdapFilter::And(children) => {
            let parts = children
                .iter()
                .filter_map(|child| pushdown(child, params, depth + 1))
                .map(|part| format!("({part})"))
                .collect::<Vec<_>>();
            (!parts.is_empty()).then(|| parts.join(" AND "))
        }
        LdapFilter::Or(children) if !children.is_empty() => {
            let mark = params.len();
            let parts = children
                .iter()
                .map(|child| pushdown(child, params, depth + 1).map(|part| format!("({part})")))
                .collect::<Option<Vec<_>>>();
            if parts.is_none() {
                params.truncate(mark);
            }
            Some(parts?.join(" OR "))
        }
        // C-collation lower() folds ASCII only, exactly like `eq_ignore_ascii_case`.
        LdapFilter::Equality(name, value) => match name.to_ascii_lowercase().as_str() {
            "class" | "objectclass" => Some(match value.to_ascii_lowercase().as_str() {
                "group" => "e.kind='group'".into(),
                "person" => "e.kind='person'".into(),
                "service" => "e.kind='service'".into(),
                "account" => "e.kind<>'group'".into(),
                "posixaccount" => format!("e.kind<>'group' AND {UNIX}"),
                "posixgroup" => format!("e.kind='group' AND {UNIX}"),
                // Directory rows carry no other class; the root entry is not a row.
                _ => "FALSE".into(),
            }),
            attribute => {
                let column = match attribute {
                    "name" | "uid" => "e.name",
                    "uuid" | "entryuuid" => "e.id::text",
                    "displayname" | "cn" => DISPLAY,
                    _ => return None,
                };
                let value = bind(params, value.clone())?;
                Some(format!(
                    "lower(({column}) COLLATE \"C\")=lower({value} COLLATE \"C\")"
                ))
            }
        },
        LdapFilter::Present(name) => match name.to_ascii_lowercase().as_str() {
            "gidnumber" => Some(UNIX.into()),
            "uidnumber" | "loginshell" | "homedirectory" => {
                Some(format!("e.kind<>'group' AND {UNIX}"))
            }
            "member" => Some("e.kind='group'".into()),
            _ => None,
        },
        LdapFilter::Substring(name, pattern)
            if matches!(name.to_ascii_lowercase().as_str(), "name" | "uid") =>
        {
            let mut pieces = pattern
                .initial
                .iter()
                .chain(&pattern.any)
                .chain(&pattern.final_);
            // Unicode lowercasing of non-ASCII text is not C-collation lower().
            if !pieces.all(|piece| piece.is_ascii()) {
                return None;
            }
            let mut like = pattern
                .initial
                .as_deref()
                .map(like_escape)
                .unwrap_or_default();
            like.push('%');
            for part in &pattern.any {
                like.push_str(&like_escape(part));
                like.push('%');
            }
            if let Some(end) = &pattern.final_ {
                like.push_str(&like_escape(end));
            }
            let like = bind(params, like.to_ascii_lowercase())?;
            // Names are ASCII by schema; any other name falls back to memory matching.
            Some(format!(
                "lower(e.name COLLATE \"C\") LIKE {like} OR octet_length(e.name)<>char_length(e.name)"
            ))
        }
        _ => None,
    }
}
/// RFC filter composition preserves undefined values, including under NOT.
fn matches(
    entry: &Entry,
    filter: &LdapFilter,
    budget: &mut u32,
) -> Result<Option<bool>, LdapResultCode> {
    if *budget == 0 {
        return Err(LdapResultCode::AdminLimitExceeded);
    }
    *budget -= 1;
    let evaluate = |name: &str, predicate: &dyn Fn(&str) -> bool| {
        entry
            .get(name)
            .map(|values| values.iter().any(|v| predicate(v)))
            .or_else(|| known(name).then_some(false))
    };
    Ok(match filter {
        LdapFilter::And(children) => {
            let mut result = Some(true);
            for child in children {
                match matches(entry, child, budget)? {
                    Some(false) => return Ok(Some(false)),
                    None => result = None,
                    _ => {}
                }
            }
            result
        }
        LdapFilter::Or(children) => {
            let mut result = Some(false);
            for child in children {
                match matches(entry, child, budget)? {
                    Some(true) => return Ok(Some(true)),
                    None => result = None,
                    _ => {}
                }
            }
            result
        }
        LdapFilter::Not(child) => matches(entry, child, budget)?.map(|v| !v),
        LdapFilter::Equality(name, value) => evaluate(name, &|v| v.eq_ignore_ascii_case(value)),
        LdapFilter::Present(name) => known(name).then(|| entry.get(name).is_some()),
        LdapFilter::Substring(name, pattern) => evaluate(name, &|value| {
            let text = value.to_lowercase();
            let mut remainder = text.as_str();
            if let Some(start) = &pattern.initial {
                let start = start.to_lowercase();
                let Some(next) = remainder.strip_prefix(&start) else {
                    return false;
                };
                remainder = next;
            }
            for part in &pattern.any {
                let part = part.to_lowercase();
                let Some(index) = remainder.find(&part) else {
                    return false;
                };
                remainder = &remainder[index + part.len()..];
            }
            pattern
                .final_
                .as_ref()
                .is_none_or(|end| remainder.ends_with(&end.to_lowercase()))
        }),
        LdapFilter::GreaterOrEqual(name, value) => evaluate(name, &|v| order(v, value).is_ge()),
        LdapFilter::LessOrEqual(name, value) => evaluate(name, &|v| order(v, value).is_le()),
        LdapFilter::Approx(_, _) | LdapFilter::Extensible(_) => None,
    })
}
/// Numeric POSIX fields order numerically; textual attributes use case-ignore ordering.
fn order(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<i64>(), b.parse::<i64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => a.to_lowercase().cmp(&b.to_lowercase()),
    }
}
/// A consistent snapshot covers source authority, filter values and returned attributes.
pub(super) async fn run(
    state: &AppState,
    base: &str,
    identity: &Identity,
    request: &LdapSearchRequest,
) -> Result<(Vec<LdapSearchResultEntry>, LdapResultCode), ApiError> {
    let _permit = DB_WORK.acquire().await.map_err(|_| ApiError::Unavailable)?;
    let tx = state
        .db
        .begin_with_config(
            Some(IsolationLevel::RepeatableRead),
            Some(AccessMode::ReadOnly),
        )
        .await?;
    let (access, policy) = identity::access(&tx, identity).await?;
    let anonymous = matches!(identity, Identity::Anonymous);
    let mut filter_limit = policy.limit_search_max_filter_test.min(8192);
    let mut max_results = policy.limit_search_max_results;
    if anonymous {
        filter_limit = filter_limit.min(ANONYMOUS_MAX_FILTER_TEST);
        max_results = max_results.min(ANONYMOUS_MAX_RESULTS);
    }
    let attrs: i32 = sql::one(&tx, "SELECT queryable_attrs FROM ldap_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?
        .try_get("", "queryable_attrs")?;
    if request.attrs.len() > attrs as usize || request.sizelimit < 0 || request.timelimit < 0 {
        return Ok((vec![], LdapResultCode::AdminLimitExceeded));
    }
    let parsed = url::Url::parse(&state.origin).map_err(|_| ApiError::Unavailable)?;
    let host = parsed.host_str().ok_or(ApiError::Unavailable)?;
    let mut candidates = vec![];
    let mut identifiers = vec![];
    let mut truncated = false;
    if request.base.is_empty() {
        if request.scope != LdapSearchScope::Base {
            return Err(ApiError::NotFound);
        }
        let mut root = Entry::new(String::new());
        root.put("objectclass", vec!["top".into()]);
        root.put("namingcontexts", vec![base.into()]);
        root.put("supportedldapversion", vec!["3".into()]);
        root.put("supportedextension", vec![OID_WHOAMI.into()]);
        root.put("vendorname", vec!["DGP".into()]);
        candidates.push(root);
    } else {
        let (context, selector) = context(&tx, base, &request.base).await?;
        if let Some(selector) = selector {
            let id = select(&tx, &selector, host).await?;
            if matches!(
                request.scope,
                LdapSearchScope::Base | LdapSearchScope::Subtree
            ) {
                identifiers.push((id, context));
            }
        } else {
            if matches!(
                request.scope,
                LdapSearchScope::Base | LdapSearchScope::Subtree
            ) {
                let mut root = Entry::new(context.clone());
                root.put("class", vec!["domain".into()]);
                root.put("name", vec![host.into()]);
                root.alias("objectclass", "class");
                candidates.push(root);
            }
            if request.scope != LdapSearchScope::Base {
                let mut params = vec![];
                let narrowing = pushdown(&request.filter, &mut params, 0)
                    .map(|condition| format!(" AND ({condition})"))
                    .unwrap_or_default();
                let mut values = vec![(i64::from(filter_limit) + 1).into()];
                values.extend(params.into_iter().map(Into::into));
                let rows = sql::all(
                    &tx,
                    &format!(
                        "SELECT e.id FROM directory_entry e WHERE e.deleted_at IS NULL{narrowing} ORDER BY e.id LIMIT $1"
                    ),
                    values,
                )
                .await?;
                truncated = rows.len() > filter_limit as usize;
                for row in rows.into_iter().take(filter_limit as usize) {
                    identifiers.push((row.try_get("", "id")?, context.clone()));
                }
            }
        }
    }
    let limit = if request.sizelimit > 0 {
        max_results.min(request.sizelimit as u32)
    } else {
        max_results
    };
    let mut budget = filter_limit;
    let mut response_bytes = 0usize;
    let mut entries = vec![];
    let mut code = LdapResultCode::Success;
    let mut roots = candidates.into_iter();
    let mut identifiers = identifiers.into_iter();
    loop {
        if roots.len() == 0 && identifiers.len() == 0 {
            break;
        }
        if budget == 0 {
            code = LdapResultCode::AdminLimitExceeded;
            break;
        }
        let candidate = if let Some(root) = roots.next() {
            root
        } else if let Some((id, context)) = identifiers.next() {
            // Construction costs several queries, so it spends the filter budget too.
            budget -= 1;
            entry(&tx, id, host, &context, access.as_ref()).await?
        } else {
            break;
        };
        match matches(&candidate, &request.filter, &mut budget) {
            Ok(Some(true)) => {
                if entries.len() >= limit as usize {
                    code = LdapResultCode::SizeLimitExceeded;
                    break;
                }
                let projected = candidate.project(request);
                response_bytes += projected.size();
                if response_bytes > 4 * 1024 * 1024 {
                    code = LdapResultCode::AdminLimitExceeded;
                    break;
                }
                entries.push(projected);
            }
            Err(error) => {
                code = error;
                break;
            }
            _ => {}
        }
    }
    if truncated && code == LdapResultCode::Success {
        code = LdapResultCode::AdminLimitExceeded;
    }
    tx.commit().await?;
    Ok((entries, code))
}
/// Compare uses the same visible attributes as search, preventing private-data probes.
pub(super) async fn compare(
    state: &AppState,
    base: &str,
    identity: &Identity,
    request: LdapCompareRequest,
) -> Result<LdapResultCode, ApiError> {
    let _permit = DB_WORK.acquire().await.map_err(|_| ApiError::Unavailable)?;
    let tx = state
        .db
        .begin_with_config(
            Some(IsolationLevel::RepeatableRead),
            Some(AccessMode::ReadOnly),
        )
        .await?;
    let (access, _) = identity::access(&tx, identity).await?;
    let (context, selector) = context(&tx, base, &request.dn).await?;
    let selector = selector.ok_or(ApiError::NotFound)?;
    let parsed = url::Url::parse(&state.origin).map_err(|_| ApiError::Unavailable)?;
    let host = parsed.host_str().ok_or(ApiError::Unavailable)?;
    let id = select(&tx, &selector, host).await?;
    let entry = entry(&tx, id, host, &context, access.as_ref()).await?;
    let code = match entry.get(&request.atype) {
        None => LdapResultCode::NoSuchAttribute,
        Some(values) => {
            if values
                .iter()
                .any(|v| v.as_bytes().eq_ignore_ascii_case(&request.val))
            {
                LdapResultCode::CompareTrue
            } else {
                LdapResultCode::CompareFalse
            }
        }
    };
    tx.commit().await?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A hidden mail attribute is absent even under negation; unknown rules stay undefined.
    #[test]
    fn ldap_missing_attributes_and_three_valued_filters() {
        let entry = Entry::new("name=test,dc=example".into());
        let mail = LdapFilter::Equality("mail".into(), "private@example.com".into());
        assert_eq!(matches(&entry, &mail, &mut 10).unwrap(), Some(false));
        assert_eq!(
            matches(&entry, &LdapFilter::Not(Box::new(mail)), &mut 10).unwrap(),
            Some(true)
        );
        let unknown = LdapFilter::Approx("name".into(), "test".into());
        assert_eq!(
            matches(&entry, &LdapFilter::Not(Box::new(unknown)), &mut 10).unwrap(),
            None
        );
        assert_eq!(
            matches(&entry, &LdapFilter::Present("unrecognized".into()), &mut 10).unwrap(),
            None
        );
        let nested = LdapFilter::Not(Box::new(LdapFilter::Present("mail".into())));
        assert_eq!(
            matches(&entry, &nested, &mut 1),
            Err(LdapResultCode::AdminLimitExceeded)
        );
    }

    fn eq(name: &str, value: &str) -> LdapFilter {
        LdapFilter::Equality(name.into(), value.into())
    }

    /// Cheap filters narrow candidate rows; anything else falls back to memory.
    #[test]
    fn ldap_filter_pushdown_selection() {
        let mut params = vec![];
        let condition = pushdown(&eq("UID", "Alice"), &mut params, 0).unwrap();
        assert_eq!(
            condition,
            "lower((e.name) COLLATE \"C\")=lower($2::text COLLATE \"C\")"
        );
        assert_eq!(params, ["Alice"]);

        let mut params = vec![];
        let filter = LdapFilter::And(vec![
            eq("objectClass", "posixAccount"),
            eq("mail", "private@example.com"),
            eq("entryUUID", "X"),
        ]);
        let condition = pushdown(&filter, &mut params, 0).unwrap();
        assert!(condition.starts_with("(e.kind<>'group' AND EXISTS("));
        assert!(condition.ends_with("lower($2::text COLLATE \"C\"))"));
        assert_eq!(params, ["X"]);
        let mut params = vec![];
        assert_eq!(
            pushdown(&eq("objectclass", "top"), &mut params, 0).as_deref(),
            Some("FALSE")
        );

        // One unnarrowed alternative disables the whole OR without stray binds.
        let mut params = vec![];
        let filter = LdapFilter::Or(vec![eq("uid", "a"), eq("mail", "x")]);
        assert_eq!(pushdown(&filter, &mut params, 0), None);
        assert!(params.is_empty());
        let filter = LdapFilter::Or(vec![eq("uid", "a"), eq("cn", "b")]);
        let condition = pushdown(&filter, &mut params, 0).unwrap();
        assert!(condition.contains("$2::text") && condition.contains("$3::text"));
        assert_eq!(params, ["a", "b"]);

        // NOT, unknown attributes, NUL values and deep nesting are never narrowed.
        let mut params = vec![];
        let not = LdapFilter::Not(Box::new(eq("uid", "a")));
        assert_eq!(pushdown(&not, &mut params, 0), None);
        assert_eq!(pushdown(&eq("uid", "a\0"), &mut params, 0), None);
        assert_eq!(
            pushdown(&LdapFilter::Present("uid".into()), &mut params, 0),
            None
        );
        let mut deep = eq("uid", "a");
        for _ in 0..=PUSHDOWN_DEPTH {
            deep = LdapFilter::And(vec![deep]);
        }
        assert_eq!(pushdown(&deep, &mut params, 0), None);
        assert!(params.is_empty());
        let wide = LdapFilter::And((0..=PUSHDOWN_PARAMS).map(|_| eq("uid", "a")).collect());
        pushdown(&wide, &mut params, 0).unwrap();
        assert_eq!(params.len(), PUSHDOWN_PARAMS);
    }

    /// Substrings on names become escaped LIKE patterns; non-ASCII is left to memory.
    #[test]
    fn ldap_substring_pushdown_escapes_like() {
        let mut params = vec![];
        let filter = LdapFilter::Substring(
            "name".into(),
            LdapSubstringFilter {
                initial: Some("A_b".into()),
                any: vec!["%".into()],
                final_: Some("z\\".into()),
            },
        );
        let condition = pushdown(&filter, &mut params, 0).unwrap();
        assert!(condition.starts_with("lower(e.name COLLATE \"C\") LIKE $2::text OR "));
        assert_eq!(params, ["a\\_b%\\%%z\\\\"]);
        let filter = LdapFilter::Substring(
            "uid".into(),
            LdapSubstringFilter {
                initial: Some("\u{212a}".into()),
                any: vec![],
                final_: None,
            },
        );
        assert_eq!(pushdown(&filter, &mut params, 0), None);
        let filter = LdapFilter::Substring(
            "cn".into(),
            LdapSubstringFilter {
                initial: Some("a".into()),
                any: vec![],
                final_: None,
            },
        );
        assert_eq!(pushdown(&filter, &mut params, 0), None);
        assert_eq!(params.len(), 1);
    }
}
