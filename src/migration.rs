//! Versioned PostgreSQL schema migrations, run explicitly before serving.

use sea_orm_migration::prelude::*;

/// Ordered schema history. Existing migrations must never be edited after release.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261130_000001_directory::Migration),
            Box::new(m20261201_000002_groups::Migration),
            Box::new(m20261201_000003_auth::Migration),
            Box::new(m20261201_000004_services::Migration),
            Box::new(m20261201_000005_system::Migration),
            Box::new(m20261201_000006_unix::Migration),
            Box::new(m20261201_000007_mail::Migration),
            Box::new(m20261201_000008_oidc::Migration),
            Box::new(m20261201_000009_service_oauth::Migration),
            Box::new(m20261201_000010_ldap::Migration),
            Box::new(m20261201_000011_radius::Migration),
            Box::new(m20261201_000012_certificates::Migration),
            Box::new(m20261201_000013_sync::Migration),
            Box::new(m20261201_000014_declarative::Migration),
            Box::new(m20261201_000015_credential_changes::Migration),
            Box::new(m20261201_000016_identify::Migration),
            Box::new(m20261201_000017_attestation::Migration),
            Box::new(m20261201_000018_password_feedback::Migration),
            Box::new(m20261201_000019_builtin_administrators::Migration),
            Box::new(m20261201_000020_legacy_unix_passwords::Migration),
            Box::new(m20261201_000021_legacy_primary_passwords::Migration),
            Box::new(m20261201_000022_oauth_device::Migration),
            Box::new(m20261201_000023_inbound_federation::Migration),
            Box::new(m20261201_000024_custom_extensions::Migration),
            Box::new(m20261202_000025_authentication_rate::Migration),
        ]
    }
}

/// Per-application cryptography and durable OAuth authorization state.
mod m20261201_000008_oidc {
    use super::*;
    /// Register the OIDC schema after mail workflows.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000008_oidc"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0008_oidc.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("OIDC migrations are irreversible".into()))
        }
    }
}

/// Shared namespace, built-in roles and nested memberships.
mod m20261201_000002_groups {
    use super::*;

    /// Add directory groups without rewriting the existing person migration.
    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000002_groups"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0002_groups.sql"))
                .await?;
            Ok(())
        }

        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "directory migrations are irreversible".into(),
            ))
        }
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

/// Persistent credentials, single-use enrollment and revocable sessions.
mod m20261201_000003_auth {
    use super::*;
    /// Add credential/session storage without exposing bearer secrets.
    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000003_auth"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0003_auth.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "authentication migrations are irreversible".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Inline migration modules must have unique identifiers; preserve the first release name.
    #[test]
    fn migration_names_remain_unique() {
        let migrations = Migrator::migrations();
        let names = migrations
            .iter()
            .map(|m| m.name())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(names.len(), migrations.len());
        assert_eq!(migrations[0].name(), "migration");
    }
}

/// Owned machine identities and individually revocable credentials.
mod m20261201_000004_services {
    use super::*;
    /// Add service account storage to the common directory namespace.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000004_services"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0004_services.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("service migrations are irreversible".into()))
        }
    }
}

/// Domain policy, public identity and keyed name reservations.
mod m20261201_000005_system {
    use super::*;
    /// Add settings and memorials without altering prior migration history.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000005_system"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0005_system.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("domain migrations are irreversible".into()))
        }
    }
}

/// Shared POSIX number allocation and isolated machine credentials.
mod m20261201_000006_unix {
    use super::*;
    /// Register the Unix schema after the domain settings migration.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000006_unix"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0006_unix.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("Unix migrations are irreversible".into()))
        }
    }
}

/// Durable outgoing messages and opt-in mailbox verification.
mod m20261201_000007_mail {
    use super::*;
    /// Register private mail storage and workflow controls.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000007_mail"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0007_mail.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("mail migrations are irreversible".into()))
        }
    }
}

/// Machine OAuth grants share the source API token's authority.
mod m20261201_000009_service_oauth {
    use super::*;
    /// Register service bindings without rewriting OIDC history.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000009_service_oauth"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0009_service_oauth.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "machine OAuth migrations are irreversible".into(),
            ))
        }
    }
}

/// Scoped legacy credentials and bounded LDAPS configuration.
mod m20261201_000010_ldap {
    use super::*;
    /// Register the read-only LDAP gateway's persistent configuration.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000010_ldap"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0010_ldap.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("LDAP migrations are irreversible".into()))
        }
    }
}

/// Network-only credentials and live access/VLAN policy.
mod m20261201_000011_radius {
    use super::*;
    /// Register the dedicated RADIUS integration schema.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000011_radius"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0011_radius.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom("RADIUS migrations are irreversible".into()))
        }
    }
}

/// Shared immutable account bindings for client certificate public keys.
mod m20261201_000012_certificates {
    use super::*;
    /// Register certificate mappings independently from TLS trust configuration.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000012_certificates"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0012_certificates.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "certificate migrations are irreversible".into(),
            ))
        }
    }
}

/// Incoming source authority and atomic import checkpoints.
mod m20261201_000013_sync {
    use super::*;
    /// Register synchronization tables and canonical write guards.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000013_sync"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0013_sync.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "source authority migrations are irreversible".into(),
            ))
        }
    }
}

/// Applied local entry assertions are distinct from structural SQL migrations.
mod m20261201_000014_declarative {
    use super::*;
    /// Store the digest only after the asserted file transaction succeeds.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000014_declarative"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0014_declarative.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "entry assertion migrations are irreversible".into(),
            ))
        }
    }
}

/// Track password changes independently from credential enrollment.
mod m20261201_000015_credential_changes {
    use super::*;
    /// Register the dedicated password-change timestamp.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000015_credential_changes"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0015_credential_changes.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "credential migrations are irreversible".into(),
            ))
        }
    }
}

/// Reciprocal identity proof without additional account authority.
mod m20261201_000016_identify {
    use super::*;
    /// Register short-lived verification state and persistent rate-limit evidence.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000016_identify"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0016_identify.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "identity proof migrations are irreversible".into(),
            ))
        }
    }
}

/// Manufacturer/model trust with revisioned approval and durable auditing.
mod m20261201_000017_attestation {
    use super::*;
    /// Register trust profiles independently from authentication credentials.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000017_attestation"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0017_attestation.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "attestation migrations are irreversible".into(),
            ))
        }
    }
}

/// Bounded account-scoped password preview usage without retaining submitted secrets.
mod m20261201_000018_password_feedback {
    use super::*;
    /// Register a persistent quota across replacement edit capabilities.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000018_password_feedback"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0018_password_feedback.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "password preview migrations are irreversible".into(),
            ))
        }
    }
}

/// Stable emergency identities with no initial authentication material.
mod m20261201_000019_builtin_administrators {
    use super::*;
    /// Register protected identities and their separate administration roles.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000019_builtin_administrators"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!(
                    "../migrations/0019_builtin_administrators.sql"
                ))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "built-in identity migrations are irreversible".into(),
            ))
        }
    }
}

/// Preserve import identity across verified password-algorithm upgrades.
mod m20261201_000020_legacy_unix_passwords {
    use super::*;
    /// Register idempotent imports and a narrowly scoped verification write guard.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000020_legacy_unix_passwords"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0020_legacy_unix_passwords.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "legacy password migrations are irreversible".into(),
            ))
        }
    }
}

/// Store migration-only primary credentials without asserting a second factor.
mod m20261201_000021_legacy_primary_passwords {
    use super::*;
    /// Register idempotent imports and a narrowly scoped verification write guard.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000021_legacy_primary_passwords"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!(
                    "../migrations/0021_legacy_primary_passwords.sql"
                ))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "legacy password migrations are irreversible".into(),
            ))
        }
    }
}

/// Durable device approvals and polling survive application restarts.
mod m20261201_000022_oauth_device {
    use super::*;
    /// Register the device-grant state machine and bounded attempt counters.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000022_oauth_device"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0022_oauth_device.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "device grant migrations are irreversible".into(),
            ))
        }
    }
}

/// Explicit upstream trust and browser-bound authentication proofs.
mod m20261201_000023_inbound_federation {
    use super::*;
    /// Register inbound providers, credentials and single-use ceremonies.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000023_inbound_federation"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0023_inbound_federation.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "inbound trust migrations are irreversible".into(),
            ))
        }
    }
}

/// Typed auxiliary schema and source-owned entry extension values.
mod m20261201_000024_custom_extensions {
    use super::*;
    /// Register custom definitions without changing built-in identity fields.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261201_000024_custom_extensions"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!(
                    "../migrations/0024_custom_directory_extensions.sql"
                ))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "custom schema migrations are irreversible".into(),
            ))
        }
    }
}

/// Replica-shared authentication admission without retaining peer or account names.
mod m20261202_000025_authentication_rate {
    use super::*;
    /// Register fixed-window authentication attempt buckets.
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261202_000025_authentication_rate"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .get_connection()
                .execute_unprepared(include_str!("../migrations/0025_authentication_rate.sql"))
                .await?;
            Ok(())
        }
        async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
            Err(DbErr::Custom(
                "authentication rate migrations are irreversible".into(),
            ))
        }
    }
}
