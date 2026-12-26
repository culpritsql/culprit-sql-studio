//! What the analysis of one original says about the hour of its statements.
use crate::DiagnosticEvidenceRef;
use culprit_model::{
    NativeQueryIdentity, UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{HourPage, UtcHour},
    workload::heavy::{FinishedHour, HeavyStatement},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq)]
pub struct AnalyzedHour {
    pub page: HourPage,
    /// The page of the next hour, if the original has the first minutes of it too.
    pub next: Option<HourPage>,
    /// `None` if the original isn't a history of statements.
    pub recorded: Option<RecordedHour>,
}

impl From<HourPage> for AnalyzedHour {
    fn from(page: HourPage) -> Self {
        Self { page, next: None, recorded: None }
    }
}

/// The collector keeps it until the incidents of the statements are up to date.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordedHour {
    pub history: CollectedQueryPopulation,
    /// When the hour started.
    pub hour: UtcInstant,
    /// How far it was read. At most up to its end.
    pub until: UtcInstant,
    /// The statements that needed a large part of it, also if that is normal for them.
    pub heavy: Vec<HeavyStatement>,
    /// Where their texts are, as far as another original has them.
    pub texts: Vec<RecordedText>,
    /// The hour is over with this capture. These had a large part of it at some time before that.
    pub finished: Vec<FinishedHour>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordedText {
    pub query: NativeQueryIdentity,
    pub row: DiagnosticEvidenceRef,
}

impl RecordedHour {
    /// Without any statement.
    pub fn new(history: CollectedQueryPopulation, hour: UtcInstant, until: UtcInstant) -> Self {
        Self { history, hour, until, heavy: Vec::new(), texts: Vec::new(), finished: Vec::new() }
    }

    pub fn is_valid(&self) -> bool {
        let hour = UtcHour::containing(&self.hour);
        hour.start().as_ref() == Some(&self.hour)
            && self.hour < self.until
            && hour.end().is_some_and(|end| self.until <= end)
            && self.heavy.iter().all(|statement| statement.is_valid() && statement.hour == self.hour)
            && self.finished.iter().all(FinishedHour::is_valid)
            && self.texts.iter().all(|text| self.heavy.iter().any(|heavy| heavy.queries.contains(&text.query)))
    }
}
