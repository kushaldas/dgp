//! Versioned PostgreSQL schema migrations, run explicitly before serving.

use sea_orm_migration::prelude::*;

/// Ordered schema history. The initial identity becomes immutable at first release.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261202_000001_initial::Migration),
            Box::new(m20261202_000002_federation_consent::Migration),
            Box::new(m20261203_000003_federation_signing_policy::Migration),
        ]
    }
}

/// Complete pre-release database baseline.
mod m20261202_000001_initial {
    use super::*;

    /// Create the complete initial directory schema and built-in records.
    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261202_000001_initial"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0001_initial.sql"))
                .await?;
            Ok(())
        }

        async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "initial directory schema is irreversible; restore a backup".into(),
            ))
        }
    }
}

/// Bind consent to the actual RP and discard ambiguous legacy approvals.
mod m20261202_000002_federation_consent {
    use super::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261202_000002_federation_consent"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0002_federation_consent.sql"))
                .await?;
            Ok(())
        }

        async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "consent isolation cannot be safely reversed".into(),
            ))
        }
    }
}

/// Re-resolve registrations whose signed response requirements were discarded.
mod m20261203_000003_federation_signing_policy {
    use super::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261203_000003_federation_signing_policy"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!(
                    "../migrations/0003_federation_signing_policy.sql"
                ))
                .await?;
            Ok(())
        }

        async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "discarded federation snapshots cannot be restored".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_preserves_baseline_and_adds_consent_isolation() {
        let migrations = Migrator::migrations();
        assert_eq!(migrations.len(), 3);
        assert_eq!(
            migrations[2].name(),
            "m20261203_000003_federation_signing_policy"
        );
        assert_eq!(migrations[1].name(), "m20261202_000002_federation_consent");
        assert_eq!(migrations[0].name(), "m20261202_000001_initial");
    }
}
