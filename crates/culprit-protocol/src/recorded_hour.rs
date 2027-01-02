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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_read::tests::episode::evidence;
    use culprit_model::{
        ledger::TextRules,
        workload::{
            family::{StatementId, WorkExtent},
            heavy::{HeavyMeasure, HeavyWork},
        },
    };

    fn at(minute: u32) -> UtcInstant {
        UtcInstant::parse(&format!("2026-10-01T{:02}:{:02}:00Z", 10 + minute / 60, minute % 60)).unwrap()
    }

    /// One statement failed half of the time, its text is in another original, and the hour is over.
    fn hour() -> RecordedHour {
        let (statement, text_rules) =
            (StatementId::HashOnly { hash: "0x1".into(), schema: None }, TextRules { redaction: 1, comparison: 1 });
        let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
        let work = vec![HeavyWork {
            measure: HeavyMeasure::FailedRuns,
            own: 5,
            whole: 10,
            extent: WorkExtent::Exact,
            highest_before: 0,
            hours_read: 24,
            last: None,
            is_unusual: true,
        }];
        let heavy = HeavyStatement {
            statement: statement.clone(),
            text_rules,
            hour: at(0),
            so_far: None,
            queries: vec![query.clone()],
            work: work.clone(),
        };
        RecordedHour {
            heavy: vec![heavy],
            texts: vec![RecordedText { query, row: evidence("text") }],
            finished: vec![FinishedHour { statement, text_rules, work }],
            ..RecordedHour::new(CollectedQueryPopulation::Unpartitioned, at(0), at(60))
        }
    }

    /// The incidents of the statements are made from it after a restart of the collector.
    #[test]
    fn a_kept_hour_is_one_hour_with_the_statements_and_the_texts_of_that_hour() {
        let valid = |change: fn(&mut RecordedHour)| {
            let mut hour = hour();
            change(&mut hour);
            hour.is_valid()
        };
        assert!(valid(|_| {}) && valid(|hour| hour.until = at(20)));
        assert!(!valid(|hour| hour.hour = at(5)), "no hour starts then");
        assert!(!valid(|hour| hour.until = at(0)), "nothing of it was read");
        assert!(!valid(|hour| hour.until = at(61)), "more than the hour");
        assert!(!valid(|hour| hour.heavy[0].hour = at(60)), "the work of the next hour");
        assert!(!valid(|hour| hour.heavy[0].work.clear()));
        assert!(!valid(|hour| hour.finished[0].work.clear()));
        assert!(!valid(|hour| hour.texts[0].query.query_id = "8".into()), "the text of a statement that isn't here");
    }
}
