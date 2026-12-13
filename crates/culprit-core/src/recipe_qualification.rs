//! Operator-visible qualification state contains no private native scope or approval authority.
use crate::telemetry::ReadWorkSummary;
use culprit_model::CaptureIdentity;
use serde::Serialize;
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum RecipeQualificationState {
    Installed,
    Revoked,
    Refused,
}

use culprit_protocol::RecipeQualificationGap;

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
pub struct RecipeQualificationSummary {
    pub recipe_id: String,
    pub recipe_version: u32,
    pub state: RecipeQualificationState,
    pub approval_id: Option<String>,
    pub capture: Option<CaptureIdentity>,
    pub source_queries: Option<u32>,
    pub read_work: Option<ReadWorkSummary>,
    pub gaps: Vec<RecipeQualificationGap>,
}

/// Only executable provider policy issues this decision; serialized evidence cannot instantiate authority.
pub enum RecipeQualificationAssessment {
    Approve(Box<crate::telemetry::RecipeCostReceipt>),
    Refuse(Vec<RecipeQualificationGap>),
}
