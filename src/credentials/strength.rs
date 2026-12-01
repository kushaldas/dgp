//! Account-aware password guidance shared by previews and mandatory enrollment checks.
use super::{EditToken, edit, editable_fields};
use crate::{api::AppState, error::ApiError, groups, sql};
use sea_orm::{DatabaseTransaction, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tunnelbana_runtime::actix_web::{HttpResponse, web};
use uuid::Uuid;

/// Stable reasons let clients describe requirements without receiving password fragments.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reason {
    Length,
    Exposed,
    Predictable,
}
impl Reason {
    /// Existing mutation errors remain stable while previews carry richer guidance.
    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::Length => {
                "password must meet account minimum, credential-specific floor and at most 128 characters"
            }
            Self::Exposed => {
                "password appears in the mandatory exposed-password list; choose a different password"
            }
            Self::Predictable => {
                "password is too predictable; use several unrelated words or a generated password"
            }
        }
    }
}
/// A preview contains advice and policy only; never matches, guesses or the supplied secret.
#[derive(Serialize)]
pub(super) struct Report {
    pub valid: bool,
    minimum_length: u32,
    maximum_length: usize,
    score: Option<u8>,
    pub reason: Option<Reason>,
    warning: Option<String>,
    suggestions: Vec<String>,
}
/// Evaluate current policy and the mandatory breach list before bounded estimation.
pub(super) async fn assess(
    tx: &DatabaseTransaction,
    person: Uuid,
    password: &str,
    floor: u32,
) -> Result<Report, ApiError> {
    let policy = groups::effective_policy(tx, person).await?;
    let minimum = policy.password_minimum_length.max(floor);
    let mut report = Report {
        valid: false,
        minimum_length: minimum,
        maximum_length: 128,
        score: None,
        reason: None,
        warning: None,
        suggestions: Vec::new(),
    };
    let length = password.chars().count();
    if length < minimum as usize || length > 128 {
        report.reason = Some(Reason::Length);
        report.suggestions.push(format!(
            "Use between {minimum} and 128 characters, such as several unrelated words."
        ));
        return Ok(report);
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, password.as_bytes());
    let hash = digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if sql::one(
        tx,
        "SELECT hash FROM breached_password WHERE hash=$1",
        vec![hash.into()],
    )
    .await?
    .is_some()
    {
        report.reason = Some(Reason::Exposed);
        report.suggestions.push(
            "This password has been exposed. Choose a different password, not a variation of it."
                .into(),
        );
        return Ok(report);
    }
    let row = sql::one(
        tx,
        "SELECT name,display_name,mail FROM dgp_live_account WHERE id=$1",
        vec![person.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let name: String = row.try_get("", "name")?;
    let display: String = row.try_get("", "display_name")?;
    let mail: Value = row.try_get("", "mail")?;
    let mut inputs = vec![name.as_str(), display.as_str()];
    if let Some(addresses) = mail.as_array() {
        inputs.extend(addresses.iter().filter_map(Value::as_str));
    }
    let estimate = zxcvbn::zxcvbn(password, &inputs);
    report.score = Some(estimate.score().into());
    report.valid = estimate.score() >= zxcvbn::Score::Three;
    if !report.valid {
        report.reason = Some(Reason::Predictable);
        if let Some(feedback) = estimate.feedback() {
            report.warning = feedback.warning().map(|warning| warning.to_string());
            report.suggestions = feedback
                .suggestions()
                .iter()
                .map(ToString::to_string)
                .collect();
        }
        if report.suggestions.is_empty() {
            report
                .suggestions
                .push("Use several unrelated words or a generated password.".into());
        }
    }
    Ok(report)
}
/// The requested purpose selects a server-owned floor and source permission.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Primary,
    SingleFactor,
    Unix,
}
/// Private edit capabilities are required even for advisory password checks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    password: String,
    purpose: Purpose,
}
/// Rate limits are per account, so replacing an edit cannot reset the preview quota.
pub(super) async fn preview(
    state: web::Data<AppState>,
    token: EditToken,
    input: web::Json<Input>,
) -> Result<HttpResponse, ApiError> {
    let tx = state.db.begin().await?;
    let edit = edit(&tx, &state.secrets, &token.0).await?;
    let (field, floor) = match &input.purpose {
        Purpose::Primary => ("primary_password", 10),
        Purpose::SingleFactor => ("primary_password", 15),
        Purpose::Unix => ("unix_password", 15),
    };
    if (edit.addition_only && field == "unix_password")
        || !editable_fields(&tx, edit.person)
            .await?
            .iter()
            .any(|allowed| allowed == field)
    {
        return Err(ApiError::Forbidden);
    }
    let row=sql::one(&tx,"INSERT INTO password_feedback_limit(person_id,window_start,requests) VALUES($1,now(),1) ON CONFLICT(person_id) DO UPDATE SET window_start=CASE WHEN password_feedback_limit.window_start<=now()-interval '1 minute' THEN now() ELSE password_feedback_limit.window_start END,requests=CASE WHEN password_feedback_limit.window_start<=now()-interval '1 minute' THEN 1 ELSE password_feedback_limit.requests+1 END WHERE password_feedback_limit.window_start<=now()-interval '1 minute' OR password_feedback_limit.requests<30 RETURNING requests",vec![edit.person.into()]).await?;
    if row.is_none() {
        tx.commit().await?;
        return Ok(HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", "60"))
            .json(
                serde_json::json!({"error":"Please wait a minute before checking more passwords."}),
            ));
    }
    let report = assess(&tx, edit.person, &input.password, floor).await?;
    tx.commit().await?;
    Ok(HttpResponse::Ok().json(report))
}
