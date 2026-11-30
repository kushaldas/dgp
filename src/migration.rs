//! Versioned PostgreSQL schema migrations, run explicitly before serving.

use sea_orm_migration::prelude::*;

/// Ordered schema history. Existing migrations must never be edited after release.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(m20261130_000001_directory::Migration)]
    }
}

/// First directory schema with database-enforced identity and revision invariants.
mod m20261130_000001_directory {
    use super::*;

    /// Create person storage and non-PII audit events.
    #[derive(DeriveMigrationName)]
    pub struct Migration;

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            // PostgreSQL-specific CHECKs protect invariants even if future code
            // bypasses the HTTP validators. There is deliberately no hard delete API.
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0001_directory.sql"))
                .await?;
            Ok(())
        }

        async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
            // Automatic rollback would destroy directory and audit records. Restore
            // a tested backup instead of offering a deceptively safe downgrade.
            Err(DbErr::Custom(
                "directory migration is irreversible; restore a backup".into(),
            ))
        }
    }
}
