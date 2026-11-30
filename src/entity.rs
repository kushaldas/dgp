//! SeaORM mappings for directory records and transactional audit metadata.

/// A person record, including recycled records whose names remain reserved.
pub mod person {
    use sea_orm::entity::prelude::*;

    /// Persistent person fields; public API responses use a separate projection.
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Eq)]
    #[sea_orm(table_name = "person")]
    pub struct Model {
        /// Immutable identity key, generated independently of the login name.
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        /// Canonical lowercase login name, unique including recycled entries.
        #[sea_orm(unique)]
        pub name: String,
        /// Name displayed to humans.
        pub display_name: String,
        /// Restricted personal name.
        pub legal_name: Option<String>,
        /// Ordered mail array, primary address first.
        pub mail: Json,
        /// Previously used names in chronological order.
        pub name_history: Json,
        /// Inclusive validity start.
        pub valid_from: Option<DateTimeUtc>,
        /// Exclusive validity end.
        pub expires_at: Option<DateTimeUtc>,
        /// Recycling timestamp; null means the entry is live.
        pub deleted_at: Option<DateTimeUtc>,
        /// Optimistic concurrency version, incremented on every mutation.
        pub revision: i64,
        /// Creation instant in UTC.
        pub created_at: DateTimeUtc,
        /// Last successful mutation in UTC.
        pub updated_at: DateTimeUtc,
    }

    /// No relationships are exposed before the groups feature is implemented.
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Minimal audit metadata, committed atomically with its directory mutation.
pub mod audit {
    use sea_orm::entity::prelude::*;

    /// Event identifying an operation without duplicating personal data.
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Eq)]
    #[sea_orm(table_name = "audit_event")]
    pub struct Model {
        /// Event identifier.
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        /// Stable UUID of the affected person.
        pub person_id: Uuid,
        /// Operator identity; currently the explicit bootstrap authority.
        pub actor: String,
        /// Operation name: create, update, recycle, or revive.
        pub action: String,
        /// New entry revision produced by this event.
        pub revision: i64,
        /// Event time in UTC.
        pub occurred_at: DateTimeUtc,
    }

    /// Audit history does not cascade when entries are eventually purged.
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}
