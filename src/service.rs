//! Directory transactions with row locking, revisions, and atomic audit events.

use crate::{
    auth::Operator,
    domain::PersonInput,
    entity::{audit, person},
    error::ApiError,
};
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

/// Record only operation metadata so logs do not become another PII database.
async fn record(
    tx: &DatabaseTransaction,
    model: &person::Model,
    action: &str,
    actor: &str,
) -> Result<(), ApiError> {
    audit::ActiveModel {
        id: Set(Uuid::new_v4()),
        person_id: Set(model.id),
        actor: Set(actor.into()),
        action: Set(action.into()),
        revision: Set(model.revision),
        occurred_at: Set(model.updated_at),
    }
    .insert(tx)
    .await?;
    Ok(())
}

/// Create a person and its audit event in one transaction.
pub async fn create(
    db: &DatabaseConnection,
    actor: &Operator,
    secrets: &crate::security::Secrets,
    input: PersonInput,
) -> Result<person::Model, ApiError> {
    let input = input.validate()?;
    let now = Utc::now();
    let tx = db.begin().await?;
    crate::groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    if !access.writable
        || (!access.has("idm_people_admins") && !access.has("idm_people_on_boarding"))
    {
        return Err(ApiError::Forbidden);
    }
    let id = Uuid::new_v4();
    crate::system::reserve(&tx, secrets, id, &input.name).await?;
    let person = person::ActiveModel {
        id: Set(id),
        name: Set(input.name),
        display_name: Set(input.display_name),
        legal_name: Set(input.legal_name),
        mail: Set(serde_json::json!(input.mail)),
        name_history: Set(serde_json::json!([])),
        valid_from: Set(input.valid_from),
        expires_at: Set(input.expires_at),
        deleted_at: Set(None),
        revision: Set(1),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&tx)
    .await?;
    record(&tx, &person, "create", &access.actor()).await?;
    tx.commit().await?;
    Ok(person)
}

/// Lock and check an entry so competing requests cannot lose names or revisions.
async fn locked(
    tx: &DatabaseTransaction,
    id: Uuid,
    revision: i64,
    recycled: bool,
) -> Result<person::Model, ApiError> {
    let model = person::Entity::find_by_id(id)
        .lock_exclusive()
        .one(tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    if model.deleted_at.is_some() != recycled {
        return Err(ApiError::NotFound);
    }
    if model.revision != revision {
        return Err(ApiError::Conflict);
    }
    Ok(model)
}

/// Replace editable attributes while preserving identity, creation time, and history.
pub async fn update(
    db: &DatabaseConnection,
    actor: &Operator,
    secrets: &crate::security::Secrets,
    id: Uuid,
    revision: i64,
    input: PersonInput,
) -> Result<person::Model, ApiError> {
    let input = input.validate_for(Some(id))?;
    let tx = db.begin().await?;
    crate::groups::lock_graph(&tx).await?;
    let current = locked(&tx, id, revision, false).await?;
    let access = actor.access(&tx).await?;
    if !access.writable {
        return Err(ApiError::Forbidden);
    }
    // Validity, name and mail changes can disable or redirect recovery for an
    // account; people administration may not reach into the platform silo.
    if access.person != Some(id) {
        crate::auth::account_write(&tx, &access, id).await?;
    }
    if !access.has("idm_people_admins") {
        let same_identity = current.name == input.name
            && current.display_name == input.display_name
            && current.legal_name == input.legal_name;
        let same_mail = current.mail == serde_json::json!(input.mail);
        let same_validity =
            current.valid_from == input.valid_from && current.expires_at == input.expires_at;
        if access.person == Some(id) {
            if !same_validity
                || ((current.name != input.name || current.legal_name != input.legal_name)
                    && !access.has("idm_people_self_name_write"))
                || (!same_mail && !access.has("idm_people_self_mail_write"))
            {
                return Err(ApiError::Forbidden);
            }
        } else {
            let high = crate::groups::privileged(&tx, id).await?;
            if high || !access.has("idm_service_desk") || !same_identity || !same_mail {
                return Err(ApiError::Forbidden);
            }
        }
    }
    let mut history = current.name_history.clone();
    if current.name != input.name {
        crate::system::reserve(&tx, secrets, id, &input.name).await?;
        history
            .as_array_mut()
            .ok_or(ApiError::Unavailable)?
            .push(serde_json::json!(current.name));
    }
    let mut model: person::ActiveModel = current.into();
    model.name = Set(input.name);
    model.display_name = Set(input.display_name);
    model.legal_name = Set(input.legal_name);
    model.mail = Set(serde_json::json!(input.mail));
    model.name_history = Set(history);
    model.valid_from = Set(input.valid_from);
    model.expires_at = Set(input.expires_at);
    model.revision = Set(revision.checked_add(1).ok_or(ApiError::Conflict)?);
    model.updated_at = Set(Utc::now());
    let model = model.update(&tx).await?;
    record(&tx, &model, "update", &access.actor()).await?;
    tx.commit().await?;
    Ok(model)
}

/// Move an entry into or out of the recycle bin without discarding its attributes.
pub async fn recycle(
    db: &DatabaseConnection,
    actor: &Operator,
    id: Uuid,
    revision: i64,
    revive: bool,
) -> Result<person::Model, ApiError> {
    let tx = db.begin().await?;
    crate::groups::lock_graph(&tx).await?;
    let access = actor.access(&tx).await?;
    access.write(if revive {
        "idm_recycle_bin_admins"
    } else {
        "idm_people_admins"
    })?;
    let current = locked(&tx, id, revision, revive).await?;
    if !revive {
        crate::auth::account_write(&tx, &access, id).await?;
    }
    let mut model: person::ActiveModel = current.into();
    let now = Utc::now();
    model.deleted_at = Set(if revive { None } else { Some(now) });
    model.updated_at = Set(now);
    model.revision = Set(revision.checked_add(1).ok_or(ApiError::Conflict)?);
    let model = model.update(&tx).await?;
    record(
        &tx,
        &model,
        if revive { "revive" } else { "recycle" },
        &access.actor(),
    )
    .await?;
    tx.commit().await?;
    Ok(model)
}

/// Fetch an entry from exactly one collection, hiding recycled entries from live reads.
pub async fn get(
    db: &DatabaseConnection,
    id: Uuid,
    recycled: bool,
) -> Result<person::Model, ApiError> {
    person::Entity::find_by_id(id)
        .filter(if recycled {
            person::Column::DeletedAt.is_not_null()
        } else {
            person::Column::DeletedAt.is_null()
        })
        .one(db)
        .await?
        .ok_or(ApiError::NotFound)
}
