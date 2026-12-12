//! Narrow wording inputs for index advice shared with the index advisor.

use crate::SnapshotDraft as Snapshot;

pub(crate) fn between_scans(snapshot: &Snapshot) -> culprit_checks::indexes::wording::BetweenScans {
    use culprit_checks::indexes::wording::BetweenScans;
    BetweenScans::new(snapshot.workload.as_ref().filter(|w| !w.is_windowed()).map(|w| w.source_message()))
}

#[cfg(test)]
mod tests {
    use super::Snapshot;
    use culprit_model::key;

    #[test]
    fn counter_recipes_preserve_period_wording_on_the_three_catalog_sources() {
        for fixture in [
            include_str!("../../../../../../fixtures/mssql-demo.json"),
            include_str!("../../../../../../fixtures/postgres-demo.json"),
            include_str!("../../../../../../fixtures/mysql-demo.json"),
        ] {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let access = crate::analysis::test_engine_access(&snapshot);
            let period = crate::analysis::support::counter_period_in(&snapshot, access);
            assert_eq!(period.say(), crate::analysis::support::since_phrase_in(&snapshot, access));
            for days in [0.25, 2.0] {
                for count in [0.0, 2048.0] {
                    let noun = key!("common.noun.write");
                    let per_day =
                        crate::analysis::support::counters_measure_a_day_in(&snapshot, days, access.profile());
                    assert_eq!(
                        period.how_many(count, days, noun, per_day),
                        crate::analysis::support::how_many_in(&snapshot, count, days, noun, access),
                    );
                }
            }
        }
    }
}
