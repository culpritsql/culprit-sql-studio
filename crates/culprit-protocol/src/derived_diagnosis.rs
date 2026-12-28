//! Neutral derived-diagnosis input authority, change evaluation, and evidence-referenced query/cause shapes.

use culprit_model::ObservationBounds;
use culprit_model::derived_diagnosis::{DerivedCatalogProvenance, DerivedCatalogTime, DerivedInputRole};
use culprit_model::reports::jobs::JobExecutionAssessment;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{DiagnosticCaptureRef, saved_catalog::CatalogFamily};

mod answer;
pub use answer::{
    AnsweredStatement, DerivedAnswer, DerivedAnswerKind, ListedMember, ListedRing, ListedStatements, RankedAnswer,
    RankedAnswers, RankedStatement,
};
mod case;
mod changes;
mod description;
mod diagnosis;
pub use diagnosis::DerivedDiagnosis;
mod earlier;
pub use earlier::DerivedEarlierAnswer;
mod evaluation;
pub mod explanation;
mod findings;
pub use findings::{DerivedFinding, RecordedFinding};
mod incidents;
pub use incidents::DerivedIncident;
mod left_out;
pub use left_out::DerivedLeftOut;
pub mod messages;
pub mod participants;
pub mod responsibility;
pub use participants::DerivedParticipants;
pub mod validation;
pub use case::{
    CaseVerdict, DefinedQuery, DerivedCase, DerivedClaim, DerivedConfidence, DerivedImpact, DerivedMachines,
    DerivedWaiting,
};
pub use changes::DerivedChange;
pub use description::{DerivedDiagnosisDescription, JUDGED_INPUT};
pub use evaluation::{DerivedFindingAssessment, DerivedFindingEvaluations, DerivedFindingScope};

pub const MAX_DERIVED_REFERENCES: usize = 256;
pub const MAX_DERIVED_ROWS: usize = 4096;
/// Bounds one redacted analytical row before the canonical destination envelope is added.
pub const MAX_DERIVED_RECORD_BYTES: usize = 256 * 1024;
pub const MAX_DERIVED_SQL_BYTES: usize = 64 * 1024;
pub const MAX_DERIVED_EVALUATION_BYTES: usize = 32 * 1024;
pub const MAX_DERIVED_CHECK_STATES: usize = 512;

/// A local synthesis owner, never a native acquisition source.
pub const DERIVED_DIAGNOSIS_SOURCE: &str = "culprit.derived-diagnosis";

fn derived_instant(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    culprit_model::parse_zero_offset(value).ok()
}

pub fn valid_derived_utc(value: &str) -> bool {
    derived_instant(value).is_some()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedInputReference {
    pub capture: DiagnosticCaptureRef,
    pub role: DerivedInputRole,
    pub catalog: Option<DerivedCatalogProvenance>,
}

impl DerivedInputReference {
    pub fn is_valid(&self) -> bool {
        self.capture.is_valid()
            && self.catalog.as_ref().is_none_or(|catalog| {
                valid_derived_utc(&catalog.observed_from)
                    && valid_derived_utc(&catalog.observed_until)
                    && ObservationBounds::new(&catalog.observed_from, &catalog.observed_until).is_some()
                    && catalog.native_time.as_ref().is_none_or(|time| match time {
                        DerivedCatalogTime::Utc { at } => valid_derived_utc(at),
                        DerivedCatalogTime::NativeWithoutOffset { at } => culprit_model::time::valid_local_time(at),
                    })
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "scope", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedChangeEvaluation {
    /// Known configuration values only; not schema, runtime state, resets or workload absence.
    Settings {
        previous_input: u16,
        current_input: u16,
        observed_after: String,
        observed_until: String,
    },
    /// One structural dataset compared between complete captures from its native owner.
    Catalog {
        family: CatalogFamily,
        previous_input: u16,
        current_input: u16,
        observed_after: String,
        observed_until: String,
    },
    Replication {
        previous_input: u16,
        current_input: u16,
        observed_after: String,
        observed_until: String,
    },
    /// One selected native job-record observation, including unplaced records and independent source coverage.
    JobExecutions {
        input: u16,
        assessment: JobExecutionAssessment,
    },
}

impl DerivedChangeEvaluation {
    pub fn is_valid_for(&self, inputs: &[DerivedInputReference]) -> bool {
        match self {
            Self::Settings { previous_input, current_input, observed_after, observed_until } => {
                changes::valid_catalog_window(inputs, *previous_input, *current_input, observed_after, observed_until)
            }
            Self::Catalog { previous_input, current_input, observed_after, observed_until, .. } => {
                *current_input == JUDGED_INPUT
                    && changes::valid_catalog_window(
                        inputs,
                        *previous_input,
                        *current_input,
                        observed_after,
                        observed_until,
                    )
            }
            Self::Replication { previous_input, current_input, observed_after, observed_until } => {
                let observed = |index: u16| {
                    inputs.get(usize::from(index)).is_some_and(|input| input.role == DerivedInputRole::Observation)
                };
                previous_input != current_input
                    && observed(*previous_input)
                    && observed(*current_input)
                    && valid_derived_utc(observed_after)
                    && valid_derived_utc(observed_until)
                    && ObservationBounds::new(observed_after, observed_until)
                        .is_some_and(|bounds| bounds.has_positive_duration())
            }
            Self::JobExecutions { input, assessment } => {
                inputs.get(usize::from(*input)).is_some_and(|input| input.role == DerivedInputRole::Observation)
                    && assessment.is_valid()
            }
        }
    }

    pub fn scope_key(&self) -> (u8, u16, Option<u16>) {
        match self {
            Self::Catalog { previous_input, current_input, .. } => (3, *previous_input, Some(*current_input)),
            Self::Replication { previous_input, current_input, .. } => (2, *previous_input, Some(*current_input)),
            Self::Settings { previous_input, current_input, .. } => (0, *previous_input, Some(*current_input)),
            Self::JobExecutions { input, .. } => (1, *input, None),
        }
    }

    pub fn limitation(&self) -> String {
        match self {
            Self::Catalog { .. } => culprit_model::t!("view.synthesis.context.catalog_comparison"),
            Self::Settings { .. } => culprit_model::t!("view.synthesis.context.settings_comparison"),
            Self::Replication { .. } => culprit_model::t!("view.synthesis.context.replication_comparison"),
            Self::JobExecutions { .. } => culprit_model::t!("view.synthesis.context.job_executions"),
        }
    }
}
