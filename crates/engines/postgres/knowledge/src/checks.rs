//! Decisions, verdicts and localized words over qualified read inputs.

mod configuration;
mod partitions;
mod relations;
mod statements;

pub use configuration::*;
pub use partitions::*;
pub use relations::*;
pub use statements::*;

use culprit_model::{
    Severity,
    finding::{Actionability, Confidence},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
}

impl Verdict {
    fn improve(severity: Severity, confidence: Confidence) -> Self {
        Self { severity, confidence, actionability: Actionability::OptionalImprovement }
    }

    fn observe(stopped: bool) -> Self {
        Self {
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: if stopped { Actionability::History } else { Actionability::Information },
        }
    }
}

pub struct Words {
    pub title: String,
    pub summary: String,
}
