//! Explicit offline maintenance commands and startup origin consistency checks.

use crate::{error::ApiError, groups, migration::Migrator, sql};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};

/// Pin the configured origin once; subsequent changes require the rename command.
pub async fn verify_origin(db: &DatabaseConnection, origin: &str) -> Result<(), ApiError> {
    let tx = db.begin().await?;
    groups::lock_graph(&tx).await?;
    let row = sql::one(&tx, "SELECT origin FROM domain_config", vec![])
        .await?
        .ok_or(ApiError::Unavailable)?;
    let stored: Option<String> = row.try_get("", "origin")?;
    if let Some(stored) = stored {
        if stored != origin {
            return Err(ApiError::Invalid(
                "configured origin changed; run dgp domain rename --invalidate-passkeys before starting",
            ));
        }
    } else {
        sql::exec(
            &tx,
            "UPDATE domain_config SET origin=$1",
            vec![origin.into()],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Dispatch only documented commands; unknown arguments never start the server.
pub async fn command(
    db: &DatabaseConnection,
    arguments: &[String],
    origin: &str,
) -> anyhow::Result<()> {
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["migrate"] => Migrator::up(db, None).await?,
        ["database", "verify"] | ["domain", "upgrade-check"] => {
            let report = verify(db).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            anyhow::ensure!(report["ok"] == true, "directory verification failed");
        }
        ["database", "reindex"] => {
            crate::config::require_current_schema(db).await?;
            let tables = sql::all(db,"SELECT quote_ident(tablename) AS name FROM pg_tables WHERE schemaname='public' ORDER BY tablename",vec![]).await?;
            for table in tables {
                let name: String = table.try_get("", "name")?;
                db.execute_unprepared(&format!("REINDEX TABLE public.{name}"))
                    .await?;
            }
            println!("{{\"reindexed\":true}}");
        }
        ["database", "prune"] => {
            crate::config::require_current_schema(db).await?;
            // Each pass deletes a bounded batch, so repeat until nothing expired remains.
            let mut removed = 0;
            loop {
                let pass = crate::oidc::prune(db).await?;
                removed += pass;
                if pass == 0 {
                    break;
                }
            }
            println!("{}", json!({"pruned":true,"oauth_rows_removed":removed}));
        }
        ["database", "vacuum"] => {
            crate::config::require_current_schema(db).await?;
            db.execute_unprepared("VACUUM (ANALYZE)").await?;
            println!("{{\"vacuumed\":true}}");
        }
        ["domain", "rename", "--invalidate-passkeys"] => {
            crate::config::require_current_schema(db).await?;
            let tx = db.begin().await?;
            groups::lock_graph(&tx).await?;
            let count = sql::exec(&tx,"UPDATE credential SET revoked_at=now() WHERE kind IN ('passkey','attested_passkey') AND revoked_at IS NULL",vec![]).await?.rows_affected();
            sql::exec(
                &tx,
                "UPDATE domain_security SET session_epoch=session_epoch+1",
                vec![],
            )
            .await?;
            sql::exec(
                &tx,
                "UPDATE credential_reset SET consumed_at=now() WHERE consumed_at IS NULL",
                vec![],
            )
            .await?;
            sql::exec(&tx, "DELETE FROM auth_challenge", vec![]).await?;
            sql::exec(&tx, "DELETE FROM credential_update", vec![]).await?;
            sql::exec(
                &tx,
                "UPDATE domain_config SET origin=$1,revision=revision+1",
                vec![origin.into()],
            )
            .await?;
            tx.commit().await?;
            println!(
                "{}",
                json!({"renamed":true,"origin":origin,"passkeys_revoked":count})
            );
        }
        _ => anyhow::bail!(
            "usage: dgp [serve|migrate|database verify|database reindex|database prune|database vacuum|domain upgrade-check|domain rename --invalidate-passkeys]"
        ),
    }
    Ok(())
}

/// Check registry consistency, graph cycles, constraints and migration completeness.
pub async fn verify(db: &DatabaseConnection) -> Result<Value, ApiError> {
    let tx = db.begin().await?;
    groups::lock_graph(&tx).await?;
    let mismatches: i64 = sql::one(&tx,"SELECT count(*) AS n FROM (SELECT id,name,deleted_at,'person' AS kind FROM person UNION ALL SELECT id,name,deleted_at,'service' FROM service_account UNION ALL SELECT id,name,deleted_at,'group' FROM directory_group) expected FULL JOIN directory_entry actual USING(id) WHERE expected.id IS NULL OR actual.id IS NULL OR expected.name IS DISTINCT FROM actual.name OR expected.kind IS DISTINCT FROM actual.kind OR expected.deleted_at IS DISTINCT FROM actual.deleted_at",vec![]).await?.ok_or(ApiError::Unavailable)?.try_get("","n")?;
    let cycles: i64 = sql::one(&tx,"SELECT count(*) AS n FROM directory_group g WHERE g.deleted_at IS NULL AND EXISTS(SELECT 1 FROM dgp_memberof(g.id) a WHERE a.id=g.id)",vec![]).await?.ok_or(ApiError::Unavailable)?.try_get("","n")?;
    let constraints: i64 = sql::one(&tx,"SELECT count(*) AS n FROM pg_constraint WHERE connamespace='public'::regnamespace AND NOT convalidated",vec![]).await?.ok_or(ApiError::Unavailable)?.try_get("","n")?;
    let pending = Migrator::get_pending_migrations(&tx).await?.len();
    tx.commit().await?;
    Ok(
        json!({"ok":mismatches==0 && cycles==0 && constraints==0 && pending==0,"registry_mismatches":mismatches,"membership_cycles":cycles,"unvalidated_constraints":constraints,"pending_migrations":pending}),
    )
}
