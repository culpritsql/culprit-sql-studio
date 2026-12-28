//! A job assessment accounts for every placed row. Reserve those rows before
//! fitting incidents and findings. Schema changes can use the space that remains.
use culprit_model::{Result, events::EventKind, reports::jobs::NativeJobIdentity};
use culprit_protocol::{derived_diagnosis::DerivedChange, synthesis_output_budget::OutputBudget};

pub(super) struct ReservedChanges<Identity>(Vec<DerivedChange<Identity>>);

impl<Identity: NativeJobIdentity> ReservedChanges<Identity> {
    pub(super) fn reserve(rows: Vec<DerivedChange<Identity>>, budget: &mut OutputBudget) -> Result<Self> {
        for row in &rows {
            if required(row) {
                budget.admit(row)?;
            }
        }
        Ok(Self(rows))
    }

    pub(super) fn fit(self, budget: &mut OutputBudget) -> (Vec<DerivedChange<Identity>>, usize) {
        let Self(mut changes) = self;
        let measured = changes.len();
        changes.retain(|row| required(row) || budget.admit(row).is_ok());
        let omitted = measured - changes.len();
        (changes, omitted)
    }
}

fn required<Identity>(row: &DerivedChange<Identity>) -> bool {
    row.change.kind == EventKind::JobExecution
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        derived_diagnosis::DerivedDisplayContext,
        events::{ChangeEvent, EventKind::*, EventSource},
    };

    fn change(kind: EventKind) -> DerivedChange<()> {
        DerivedChange {
            analysis_id: "example".into(),
            database: None,
            display: DerivedDisplayContext { connection_alias: "shop".into(), database_name: None, environment: None },
            change: ChangeEvent::new(kind, EventSource::Scans, "shop", "2026-10-01T10:00:00Z", "Change"),
            inputs: Vec::new(),
        }
    }

    #[test]
    fn mandatory_rows_take_precedence_without_reordering_the_changes_or_charging_twice() {
        let mut budget = OutputBudget::new(&(), 64_000, 3, 8_000, 0).unwrap();
        let changes =
            ReservedChanges::reserve(vec![change(Index), change(Table), change(JobExecution)], &mut budget).unwrap();
        budget.admit(&"incident").unwrap();
        let (kept, omitted) = changes.fit(&mut budget);
        assert_eq!(kept.iter().map(|row| row.change.kind).collect::<Vec<_>>(), [Index, JobExecution]);
        assert_eq!(omitted, 1);
        assert!(budget.admit(&"another").is_err());
    }

    #[test]
    fn a_job_assessment_cannot_be_published_without_its_placed_rows() {
        let mut budget = OutputBudget::new(&(), 64_000, 0, 8_000, 0).unwrap();
        assert!(ReservedChanges::reserve(vec![change(JobExecution)], &mut budget).is_err());
    }
}
