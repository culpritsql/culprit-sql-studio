use super::*;
use crate::resources::schedulers::fixture::with_waiting;
use culprit_model::{MeasurementScope, native_counters::NativeCounterSet};
use culprit_protocol::{ObservedSample, ObservedSourceId};

struct Counted {
    source: ObservedSourceId,
    counters: NativeCounterSet,
    is_valid: bool,
}

impl StoredRow for Counted {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, "scheduler", MeasurementScope::Server)
    }
    fn is_valid(&self) -> bool {
        self.is_valid
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        Some(SharedBody::Counters(&self.counters))
    }
}

#[test]
fn only_a_valid_row_of_the_schedulers_says_how_many_tasks_wait_for_a_worker() {
    let waiting = |source: &str, is_valid| {
        let row = Counted { source: ObservedSourceId::new(source), counters: with_waiting(0, 4), is_valid };
        tasks_without_a_worker(&RowView { own: None::<&MssqlFact<(), (), Counted>>, row: &row })
    };
    assert_eq!(waiting(SCHEDULERS.id, true), Some(Extent::times(4)));
    assert_eq!(waiting(SCHEDULERS.id, false), None);
    assert_eq!(waiting("another-source", true), None);
}
