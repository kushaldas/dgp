//! Directory groups, live recursive memberships and policy composition.

use crate::{
    api::AppState,
    auth::Operator,
    domain::PersonInput,
    error::ApiError,
    policy::{self, Policy},
};
use chrono::Utc;
use sea_orm::{
    ActiveValue::Set, DatabaseTransaction, DbBackend, FromQueryResult, QueryOrder, QuerySelect,
    Statement, TransactionTrait, entity::prelude::*,
};
use serde::{Deserialize, Serialize};
use tunnelbana_runtime::actix_web::{HttpResponse, web};

/// SeaORM storage mapping for groups. API projections add membership separately.
pub mod entity {
    use super::*;

    /// Group attributes and concurrency metadata.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
    #[sea_orm(table_name = "directory_group")]
    pub struct Model {
        /// Immutable group identifier.
        #[sea_orm(primary_key, auto_increment = false)]
        #[serde(rename = "uuid")]
        pub id: Uuid,
        /// Shared-namespace canonical name.
        pub name: String,
        /// Administrative explanation of the group's purpose.
        pub description: String,
        /// Ordered group mail addresses.
        pub mail: Json,
        /// Account or group delegated to manage this entry.
        pub entry_managed_by: Option<Uuid>,
        /// Explicit group policy, or null when policy is disabled.
        pub policy: Option<Json>,
        /// Immutable marker protecting built-in group identity.
        pub builtin: bool,
        /// Deletion marker, excluded from all effective membership queries.
        pub deleted_at: Option<DateTimeUtc>,
        /// Optimistic concurrency version.
        pub revision: i64,
        /// Creation time.
        pub created_at: DateTimeUtc,
        /// Most recent mutation time.
        pub updated_at: DateTimeUtc,
    }

    /// Relationships are traversed through the canonical recursive SQL functions.
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}
    impl ActiveModelBehavior for ActiveModel {}
}

/// Serialize graph mutations so cycle checks see all committed predecessors.
pub async fn lock_graph<C: ConnectionTrait>(db: &C) -> Result<(), ApiError> {
    db.execute_unprepared("SELECT pg_advisory_xact_lock(42674021)")
        .await?;
    Ok(())
}

/// Read-only paths that must not interleave with a graph mutation share the same lock.
/// Readers do not serialize each other; they only wait for, and briefly delay, writers.
pub async fn lock_graph_shared<C: ConnectionTrait>(db: &C) -> Result<(), ApiError> {
    db.execute_unprepared("SELECT pg_advisory_xact_lock_shared(42674021)")
        .await?;
    Ok(())
}

/// A public identity reference; it never includes PII or credential material.
#[derive(Debug, Serialize, FromQueryResult)]
pub struct EntryRef {
    /// Stable UUID.
    pub uuid: Uuid,
    /// Current canonical name.
    pub name: String,
    /// Person, service or group.
    pub kind: String,
}

/// Return every live transitive group for a directory entry.
pub async fn memberships<C: ConnectionTrait>(
    db: &C,
    subject: Uuid,
) -> Result<Vec<EntryRef>, ApiError> {
    Ok(EntryRef::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT e.id AS uuid,e.name,e.kind FROM dgp_memberof($1) a JOIN directory_entry e ON e.id=a.id ORDER BY e.name", [subject.into()])).all(db).await?)
}

/// Whether an entry holds high-privilege authority, directly or through delegation.
///
/// Membership in a group that (transitively) manages an entry confers control of that
/// entry: a group manager can join it, and a service owner can mint its tokens. Manager
/// edges therefore propagate protection exactly like membership edges, so an ordinary
/// owner group of a privileged service is itself protected.
pub async fn privileged<C: ConnectionTrait>(db: &C, entry: Uuid) -> Result<bool, ApiError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "WITH RECURSIVE authority(id) AS (
                SELECT id FROM (SELECT $1::uuid AS id UNION SELECT id FROM dgp_memberof($1)) seed
                UNION
                SELECT reach.id FROM authority a
                JOIN (SELECT id,entry_managed_by FROM directory_group WHERE deleted_at IS NULL
                      UNION ALL
                      SELECT id,entry_managed_by FROM service_account WHERE deleted_at IS NULL) managed
                  ON managed.entry_managed_by=a.id
                CROSS JOIN LATERAL (SELECT managed.id UNION SELECT id FROM dgp_memberof(managed.id)) reach
            )
            SELECT EXISTS(SELECT 1 FROM authority a JOIN directory_group g ON g.id=a.id
                WHERE g.name='idm_high_privilege' AND g.deleted_at IS NULL) AS privileged",
            [entry.into()],
        ))
        .await?
        .ok_or(ApiError::Unavailable)?;
    Ok(row.try_get("", "privileged")?)
}

/// Resolve the policy using the same membership graph as authorization.
pub async fn effective_policy<C: ConnectionTrait>(
    db: &C,
    subject: Uuid,
) -> Result<policy::EffectivePolicy, ApiError> {
    let rows = db.query_all_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT g.name,g.policy FROM directory_group g JOIN dgp_memberof($1) a ON a.id=g.id WHERE g.policy IS NOT NULL", [subject.into()])).await?;
    let mut policies = Vec::new();
    for row in rows {
        let value: Json = row.try_get("", "policy")?;
        let policy: Policy = serde_json::from_value(value).map_err(|_| ApiError::Unavailable)?;
        let name: String = row.try_get("", "name")?;
        policies.push(if name == "idm_all_persons" {
            policy.with_account_defaults()
        } else {
            policy
        });
    }
    Ok(policy::resolve(&policies))
}

/// Confirm a referenced entry exists and is not deleted.
pub async fn require_live<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(), ApiError> {
    let exists = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
            [id.into()],
        ))
        .await?;
    exists.ok_or(ApiError::NotFound).map(|_| ())
}

/// Group creation fields; management delegation is selected at creation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGroup {
    /// Login-style group name.
    name: String,
    /// Human-readable description.
    #[serde(default)]
    description: String,
    /// Primary group mail and aliases.
    #[serde(default)]
    mail: Vec<String>,
    /// Optional delegated manager.
    entry_managed_by: Option<Uuid>,
}

/// Changes to ordinary fields cannot silently change delegation or policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupDetails {
    /// Canonical group name.
    name: String,
    /// Description.
    #[serde(default)]
    description: String,
    /// Ordered mail array.
    #[serde(default)]
    mail: Vec<String>,
}

/// Common precondition for changing an existing group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    /// Last observed revision.
    revision: i64,
}

/// Bounded, stable list pagination.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    /// Requested maximum, up to 100.
    limit: Option<u64>,
    /// Exclusive UUID cursor.
    after: Option<Uuid>,
}

/// Keep group names and mail syntax aligned with account validation.
pub(crate) fn validate_details(
    name: String,
    description: &str,
    mail: Vec<String>,
    builtin: bool,
) -> Result<(String, Vec<String>), ApiError> {
    if description.chars().count() > 4096
        || description.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(ApiError::Invalid(
            "group description must contain at most 4096 printable characters",
        ));
    }
    // Built-in names are reserved; only callers holding their unchanged identity
    // may use this bypass, never creation or a rename to a reserved name.
    let validation_name = if builtin {
        "validation_only".into()
    } else {
        name.clone()
    };
    let valid = PersonInput {
        name: validation_name,
        display_name: "Group".into(),
        legal_name: None,
        mail,
        valid_from: None,
        expires_at: None,
    }
    .validate()?;
    Ok((if builtin { name } else { valid.name }, valid.mail))
}

/// Lock and check a group after acquiring the graph transaction lock.
async fn locked(
    tx: &DatabaseTransaction,
    id: Uuid,
    revision: i64,
) -> Result<entity::Model, ApiError> {
    let model = entity::Entity::find_by_id(id)
        .filter(entity::Column::DeletedAt.is_null())
        .lock_exclusive()
        .one(tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    if model.revision != revision {
        return Err(ApiError::Conflict);
    }
    Ok(model)
}

/// Commit a metadata-only audit record in the graph mutation's transaction.
async fn audit<C: ConnectionTrait>(
    tx: &C,
    model: &entity::Model,
    action: &str,
    actor: &str,
) -> Result<(), ApiError> {
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO directory_audit(id,entry_id,actor,action,revision) VALUES($1,$2,$3,$4,$5)",
        [
            Uuid::new_v4().into(),
            model.id.into(),
            actor.into(),
            action.into(),
            model.revision.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Increment the optimistic revision once for an accepted operation.
fn advance(model: &mut entity::ActiveModel, revision: i64) -> Result<(), ApiError> {
    model.revision = Set(revision.checked_add(1).ok_or(ApiError::Conflict)?);
    model.updated_at = Set(Utc::now());
    Ok(())
}

/// Attach group operations under the application's version-one API scope.
pub fn configure(routes: &mut web::ServiceConfig) {
    routes
        .route("/groups", web::post().to(create))
        .route("/groups", web::get().to(list))
        .route("/groups/{id}", web::get().to(get))
        .route("/groups/{id}", web::put().to(update))
        .route("/groups/{id}", web::patch().to(patch))
        .route("/groups/{id}", web::delete().to(delete))
        .route("/groups/{id}/members", web::get().to(members))
        .route("/groups/{id}/members", web::put().to(set_members))
        .route("/groups/{id}/manager", web::put().to(set_manager))
        .route("/groups/{id}/policy", web::put().to(set_policy))
        .route("/groups/{id}/policy", web::delete().to(clear_policy))
        .route("/entries/{id}/memberof", web::get().to(memberof))
        .route("/entries/{id}/policy", web::get().to(person_policy));
}

/// Create a group and its namespace registration atomically.
async fn create(
    actor: Operator,
    state: web::Data<AppState>,
    input: web::Json<NewGroup>,
) -> Result<HttpResponse, ApiError> {
    let input = input.into_inner();
    let (name, mail) = validate_details(input.name, &input.description, input.mail, false)?;
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write("idm_group_admins")?;
    if let Some(manager) = input.entry_managed_by {
        require_live(&tx, manager).await?;
    }
    let now = Utc::now();
    let model = entity::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name),
        description: Set(input.description),
        mail: Set(serde_json::json!(mail)),
        entry_managed_by: Set(input.entry_managed_by),
        policy: Set(None),
        builtin: Set(false),
        deleted_at: Set(None),
        revision: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&tx)
    .await?;
    audit(&tx, &model, "group.create", &access.actor()).await?;
    tx.commit().await?;
    Ok(HttpResponse::Created().json(visible(model, &access)))
}

/// Read a live group, including operator-only delegation and mail details.
async fn get(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<Json>, ApiError> {
    let access = actor.access(&state.db).await?;
    let model = entity::Entity::find_by_id(*id)
        .filter(entity::Column::DeletedAt.is_null())
        .one(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(web::Json(visible(model, &access)))
}

/// List live groups with an explicit bounded cursor.
async fn list(
    actor: Operator,
    state: web::Data<AppState>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be between 1 and 100"));
    }
    let limit = limit
        .min(access.policy.limit_search_max_results.into())
        .min(access.policy.limit_search_max_filter_test.into());
    let mut select = entity::Entity::find().filter(entity::Column::DeletedAt.is_null());
    if let Some(after) = page.after {
        select = select.filter(entity::Column::Id.gt(after));
    }
    let mut items = select
        .order_by_asc(entity::Column::Id)
        .limit(limit + 1)
        .all(&state.db)
        .await?;
    let next = if items.len() > limit as usize {
        items.pop();
        items.last().map(|g| g.id)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(serde_json::json!({"items":items.into_iter().map(|g| visible(g, &access)).collect::<Vec<_>>(),"next":next})))
}

/// Replace ordinary attributes while keeping policy and delegation separate.
async fn update(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
    input: web::Json<GroupDetails>,
) -> Result<web::Json<Json>, ApiError> {
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.group_write(&tx, *id, false).await?;
    let current = locked(&tx, *id, rev.revision).await?;
    let input = input.into_inner();
    if current.builtin && input.name != current.name {
        return Err(ApiError::Forbidden);
    }
    let (name, mail) =
        validate_details(input.name, &input.description, input.mail, current.builtin)?;
    let mut model: entity::ActiveModel = current.into();
    model.name = Set(name);
    model.description = Set(input.description);
    model.mail = Set(serde_json::json!(mail));
    advance(&mut model, rev.revision)?;
    let model = model.update(&tx).await?;
    audit(&tx, &model, "group.update", &access.actor()).await?;
    tx.commit().await?;
    Ok(web::Json(visible(model, &access)))
}

/// Preserve omitted mail, delegation and policy during an ordinary metadata edit.
async fn patch(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
    input: web::Json<Json>,
) -> Result<web::Json<Json>, ApiError> {
    let current = entity::Entity::find_by_id(*id)
        .filter(entity::Column::DeletedAt.is_null())
        .one(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    if current.revision != rev.revision {
        return Err(ApiError::Conflict);
    }
    let merged = crate::domain::overlay_metadata(
        serde_json::json!({
            "name":current.name, "description":current.description, "mail":current.mail,
        }),
        input.into_inner(),
    )?;
    let input =
        serde_json::from_value(merged).map_err(|_| ApiError::Invalid("invalid group metadata"))?;
    update(actor, state, id, rev, web::Json(input)).await
}

/// Delete a custom group from the effective graph without deleting its identity.
async fn delete(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
) -> Result<web::Json<Json>, ApiError> {
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.group_write(&tx, *id, false).await?;
    let current = locked(&tx, *id, rev.revision).await?;
    if current.builtin {
        return Err(ApiError::Forbidden);
    }
    let mut model: entity::ActiveModel = current.into();
    model.deleted_at = Set(Some(Utc::now()));
    advance(&mut model, rev.revision)?;
    let model = model.update(&tx).await?;
    audit(&tx, &model, "group.delete", &access.actor()).await?;
    tx.commit().await?;
    Ok(web::Json(visible(model, &access)))
}

/// A replacement set prevents append/remove retries from introducing duplicate edges.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    /// Direct account and group UUIDs, deduplicated and bounded by validation.
    members: Vec<Uuid>,
}

/// Replace membership only if the resulting committed graph remains acyclic.
async fn set_members(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
    input: web::Json<Members>,
) -> Result<web::Json<Json>, ApiError> {
    let unique = input
        .members
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if unique.len() != input.members.len() || unique.len() > 512 || unique.contains(&id) {
        return Err(ApiError::Invalid(
            "members must be distinct, exclude this group, and contain at most 512 entries",
        ));
    }
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.group_write(&tx, *id, false).await?;
    let current = locked(&tx, *id, rev.revision).await?;
    if matches!(
        current.name.as_str(),
        "idm_all_persons" | "idm_all_accounts"
    ) {
        return Err(ApiError::Forbidden);
    }
    for member in &unique {
        require_live(&tx, *member).await?;
    }
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "DELETE FROM group_member WHERE group_id=$1",
        [(*id).into()],
    ))
    .await?;
    for member in unique {
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO group_member(group_id,member_id) VALUES($1,$2)",
            [(*id).into(), member.into()],
        ))
        .await?;
    }
    if memberships(&tx, *id).await?.iter().any(|g| g.uuid == *id) {
        return Err(ApiError::Invalid("membership would create a cycle"));
    }
    let mut model: entity::ActiveModel = current.into();
    advance(&mut model, rev.revision)?;
    let model = model.update(&tx).await?;
    audit(&tx, &model, "group.members", &access.actor()).await?;
    tx.commit().await?;
    Ok(web::Json(visible(model, &access)))
}

/// List direct members, including automatic groups, without exposing personal data.
async fn members(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    page: web::Query<Page>,
) -> Result<HttpResponse, ApiError> {
    let access = actor.access(&state.db).await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::Invalid("limit must be between 1 and 100"));
    }
    let limit = limit
        .min(access.policy.limit_search_max_results.into())
        .min(access.policy.limit_search_max_filter_test.into());
    entity::Entity::find_by_id(*id)
        .filter(entity::Column::DeletedAt.is_null())
        .one(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut entries = EntryRef::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT e.id AS uuid,e.name,e.kind FROM directory_edges m JOIN directory_entry e ON e.id=m.member_id WHERE m.group_id=$1 AND ($2::uuid IS NULL OR e.id>$2) ORDER BY e.id LIMIT $3", [(*id).into(), page.after.into(), ((limit+1) as i64).into()])).all(&state.db).await?;
    let next = if entries.len() > limit as usize {
        entries.pop();
        entries.last().map(|e| e.uuid)
    } else {
        None
    };
    Ok(HttpResponse::Ok().json(serde_json::json!({"items":entries,"next":next})))
}

/// Manager changes have their own route and capability boundary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manager {
    /// New owner or null to remove delegation.
    entry_managed_by: Option<Uuid>,
}

/// Change delegation independently of ordinary group metadata.
async fn set_manager(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
    input: web::Json<Manager>,
) -> Result<web::Json<Json>, ApiError> {
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.group_write(&tx, *id, true).await?;
    let current = locked(&tx, *id, rev.revision).await?;
    if let Some(manager) = input.entry_managed_by {
        require_live(&tx, manager).await?;
    }
    let mut model: entity::ActiveModel = current.into();
    model.entry_managed_by = Set(input.entry_managed_by);
    advance(&mut model, rev.revision)?;
    let model = model.update(&tx).await?;
    audit(&tx, &model, "group.manager", &access.actor()).await?;
    tx.commit().await?;
    Ok(web::Json(visible(model, &access)))
}

/// Persist or disable a group policy with revision and graph serialization.
async fn save_policy(
    state: &AppState,
    actor: &Operator,
    id: Uuid,
    revision: i64,
    policy: Option<Policy>,
) -> Result<web::Json<Json>, ApiError> {
    if let Some(policy) = &policy {
        policy.validate()?;
    }
    let tx = state.db.begin().await?;
    lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    let current = locked(&tx, id, revision).await?;
    // Policy can lock out or weaken every member, so protected groups keep the
    // same access-control and silo boundary as their membership. A silo's own
    // members set its policy, as they manage its membership.
    match crate::auth::protected_group(&tx, &access, id, &current.name).await? {
        crate::auth::Protection::OwnSilo if access.writable => {}
        crate::auth::Protection::OwnSilo => return Err(ApiError::Forbidden),
        crate::auth::Protection::Privileged => {
            access.write("idm_account_policy_admins")?;
            access.write("idm_access_control_admins")?;
        }
        crate::auth::Protection::Ordinary => access.write("idm_account_policy_admins")?,
    }
    let mut model: entity::ActiveModel = current.into();
    model.policy = Set(policy.map(|p| serde_json::json!(p)));
    advance(&mut model, revision)?;
    let model = model.update(&tx).await?;
    audit(&tx, &model, "group.policy", &access.actor()).await?;
    tx.commit().await?;
    Ok(web::Json(visible(model, &access)))
}

/// Set the group's complete explicit policy; omitted settings reset to inheritance.
async fn set_policy(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
    input: web::Json<Policy>,
) -> Result<web::Json<Json>, ApiError> {
    save_policy(&state, &actor, *id, rev.revision, Some(input.into_inner())).await
}

/// Remove the group's explicit policy contribution.
async fn clear_policy(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
    rev: web::Query<Revision>,
) -> Result<web::Json<Json>, ApiError> {
    save_policy(&state, &actor, *id, rev.revision, None).await
}

/// Inspect the canonical transitive membership projection.
async fn memberof(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<Vec<EntryRef>>, ApiError> {
    actor.access(&state.db).await?;
    require_live(&state.db, *id).await?;
    Ok(web::Json(memberships(&state.db, *id).await?))
}

/// Inspect the effective policy applied to an account.
async fn person_policy(
    actor: Operator,
    state: web::Data<AppState>,
    id: web::Path<Uuid>,
) -> Result<web::Json<policy::EffectivePolicy>, ApiError> {
    actor.access(&state.db).await?;
    require_live(&state.db, *id).await?;
    Ok(web::Json(effective_policy(&state.db, *id).await?))
}

/// Group mail is projected consistently for detail, search and mutation responses.
fn visible(model: entity::Model, access: &crate::auth::Access) -> Json {
    let id = model.id;
    let mut value = serde_json::json!(model);
    if !access.mail(id)
        && let Some(fields) = value.as_object_mut()
    {
        fields.remove("mail");
    }
    value
}
