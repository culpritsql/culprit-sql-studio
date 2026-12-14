//! Evidence verdicts and check assessment records shared by portable and native pipelines.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Minimum plan-variant execution count required before treating a variant as measured evidence.
pub const PLAN_VARIANT_MIN_RUNS: f64 = 5.0;

/// Whether the inputs let a check assess its subject. Missing evidence is never a clean bill of health.
#[derive(Clone, Debug)]
pub enum CheckEvidence {
    Available,
    Unavailable(String),
    Insufficient(String),
    /// These statements were assessed, while other statements lack the required measurements.
    Queries {
        assessed: Vec<String>,
        reason: Option<String>,
    },
    NotApplicable(String),
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum CheckStatus {
    Findings,
    Assessed,
    Unavailable,
    InsufficientEvidence,
    NotApplicable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CheckAssessment {
    pub check: crate::CheckId,
    pub title: String,
    pub status: CheckStatus,
    pub reason: Option<String>,
    // Statements with complete evidence when the check's overall coverage is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub assessed_queries: Vec<String>,
}

impl CheckAssessment {
    /// A check runs once per scan. Conflicting assessments cannot prove absence.
    pub fn unique<'a>(assessments: &'a [Self], id: &str) -> Option<&'a Self> {
        let mut matches = assessments.iter().filter(|assessment| assessment.check == id);
        let assessment = matches.next()?;
        matches.next().is_none().then_some(assessment)
    }
}
