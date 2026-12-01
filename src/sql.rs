//! Small parameterized PostgreSQL helpers for polymorphic security records.

use crate::error::ApiError;
use sea_orm::{ConnectionTrait, DbBackend, ExecResult, QueryResult, Statement, Value};

/// Execute a fixed SQL statement with separately bound values.
#[tracing::instrument(name = "database.exec", skip_all)]
pub async fn exec<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    values: Vec<Value>,
) -> Result<ExecResult, ApiError> {
    Ok(db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await?)
}

/// Fetch one parameterized result, preserving absence separately from failure.
#[tracing::instrument(name = "database.one", skip_all)]
pub async fn one<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    values: Vec<Value>,
) -> Result<Option<QueryResult>, ApiError> {
    Ok(db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await?)
}

/// Fetch a bounded set from a query whose caller explicitly supplies its limit.
#[tracing::instrument(name = "database.all", skip_all)]
pub async fn all<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    values: Vec<Value>,
) -> Result<Vec<QueryResult>, ApiError> {
    Ok(db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await?)
}
