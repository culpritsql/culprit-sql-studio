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
    fn counter_recipes_preserve_period_wording_where_one_clock_dates_all_counters() {
        for fixture in [
            include_str!("../../../../../../fixtures/yugabyte-demo.json"),
            include_str!("../../../../../../fixtures/mysql-demo.json"),
        ] {
            let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let access = crate::analysis::test_engine_access(&snapshot);
            let period = crate::analysis::support::counter_period_in(&snapshot, access);
            assert_eq!(period.say(), crate::analysis::support::since_phrase_in(&snapshot, access));
            for day_span in [0.25, 2.0] {
                crate::dated_counters::counted_for(&mut snapshot, day_span * 24.0);
                let pair = snapshot.checked_pair().unwrap();
                let contributions = culprit_check_kit::Contributions::default();
                let scan = culprit_check_kit::Scan::open(
                    pair.base(),
                    access.resolved(),
                    &contributions,
                    crate::engines::builtin_analysis_policies(),
                )
                .unwrap();
                let window = culprit_check_kit::counter_period::CounterWindow::on_scan(&scan);
                // The start is a whole second, and the scan's own time isn't.
                let days = window.days.unwrap();
                assert!((0.0..1.0).contains(&((days - day_span) * 86_400.0)), "{days}");
||||||| base
                assert_eq!(days, day_span);
                let period = crate::analysis::support::counter_period_in(&snapshot, access);
                assert_eq!(period.say(), window.period.say());
                for count in [0.0, 2048.0] {
                    let noun = key!("common.noun.write");
                    let per_day =
                        crate::analysis::support::counters_measure_a_day_in(&snapshot, days, access.profile());
                    assert_eq!(window.say_per_day, per_day);
                    assert_eq!(window.how_many(count, days, noun), period.how_many(count, days, noun, per_day));
                    assert_eq!(
                        period.how_many(count, days, noun, per_day),
                        crate::analysis::support::how_many_in(&snapshot, count, days, noun, access),
                    );
                }
            }
        }
    }
}
