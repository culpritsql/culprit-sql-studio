//! Whether a statement did the work that it is named for, or only had the trouble. The same for the findings of a scan, for
//! those of the collector and for its incidents.
use crate::Scan;
use culprit_model::{
    WaitClass,
    finding::{QueryPart, QueryRef},
    workload::{
        QueryStat,
        family::{FamilyBasis, StatementId},
        share::WorkMeasure,
    },
};

/// If waiting took more than this part of its time, a long time isn't its own work.
const MOSTLY_WAITED: f64 = 0.5;

/// If a statement stands out only by the time in which it waited for others, somebody else held it up.
pub fn is_own_work(measure: WorkMeasure, mostly_waited: bool) -> bool {
    match measure {
        WorkMeasure::Elapsed => !mostly_waited,
        WorkMeasure::Wait { class } => !is_held_up(class),
        WorkMeasure::Cpu
        | WorkMeasure::Calls
        | WorkMeasure::Rows
        | WorkMeasure::LogicalReads
        | WorkMeasure::PhysicalReads
        | WorkMeasure::LogBytes
        | WorkMeasure::TemporaryBytes
        | WorkMeasure::Planning
        | WorkMeasure::Io => true,
    }
}

/// `false` also when nobody recorded its waits, because then nothing says that others held it up.
pub fn mostly_waited(elapsed_ms: f64, waits: impl IntoIterator<Item = (WaitClass, f64)>) -> bool {
    let held_up = waits.into_iter().filter(|(class, _)| is_held_up(*class));
    held_up.map(|(_, ms)| ms).sum::<f64>() > elapsed_ms * MOSTLY_WAITED
}

/// Somebody else had what it waited for. The other waits are for its own reads, its own log or its own workers.
fn is_held_up(class: WaitClass) -> bool {
    match class {
        WaitClass::Lock | WaitClass::Latch | WaitClass::Memory | WaitClass::Workers | WaitClass::Network => true,
        WaitClass::Cpu
        | WaitClass::Rpc
        | WaitClass::Storage
        | WaitClass::Io
        | WaitClass::Rows
        | WaitClass::Log
        | WaitClass::LogGovernance
        | WaitClass::Parallelism
        | WaitClass::Compilation
        | WaitClass::Other => false,
    }
}

/// What the row of the one query says that a finding about so much of this work names. `None` without that row, or if the
/// finding has several queries.
pub(crate) fn part_of(scan: &Scan<'_>, queries: &[QueryRef], measure: WorkMeasure) -> Option<QueryPart> {
    let [only] = queries else { return None };
    let queries = &scan.base().fields().workload.as_ref()?.queries;
    queries.iter().find(|query| query.id == only.id).map(|query| part(query, measure))
}

fn part(query: &QueryStat, measure: WorkMeasure) -> QueryPart {
    let waits = query.waits.iter().filter_map(|wait| wait.category.zip(wait.measured_wait_ms()));
    if !is_own_work(measure, mostly_waited(query.total_time_ms, waits)) {
        return QueryPart::HadTheTrouble;
    }
    QueryPart::DidTheWork {
        basis: match query.statement {
            Some(StatementId::HashOnly { .. }) => FamilyBasis::QueryHashOnly,
            // Every source counts under an ID that it gives to one statement.
            None | Some(StatementId::HashAndText { .. } | StatementId::Text { .. }) => FamilyBasis::VerifiedDefinition,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScanFixture;
    use culprit_model::waits::WaitStat;

    fn found(change: impl FnOnce(&mut QueryStat), measure: WorkMeasure) -> Option<QueryPart> {
        let scan = ScanFixture::healthy().query("41", "SELECT 1", change).admit();
        part_of(&scan, &[QueryRef { id: "41".into(), plan_node: None, note: None }], measure)
    }

    fn waited(class: WaitClass, part: f64) -> impl Fn(&mut QueryStat) {
        move |query| {
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(class),
                wait_type: None,
                wait_ms: Some(query.total_time_ms * part),
                tasks: None,
            }];
        }
    }

    const WORKED: Option<QueryPart> = Some(QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition });

    #[test]
    fn a_measured_query_did_its_work_unless_others_held_it_up_for_most_of_its_time() {
        assert_eq!(found(|_| {}, WorkMeasure::Elapsed), WORKED, "nobody recorded its waits");
        assert_eq!(found(waited(WaitClass::Lock, 0.4), WorkMeasure::Elapsed), WORKED);
        assert_eq!(found(waited(WaitClass::Lock, 0.6), WorkMeasure::Elapsed), Some(QueryPart::HadTheTrouble));
        assert_eq!(found(waited(WaitClass::Storage, 0.9), WorkMeasure::Elapsed), WORKED, "for its own reads");
        assert_eq!(found(waited(WaitClass::Lock, 0.9), WorkMeasure::Rows), WORKED, "it returned them all the same");
    }

    #[test]
    fn a_hash_can_be_of_several_statements() {
        let only_hash = |query: &mut QueryStat| {
            query.statement = Some(StatementId::HashOnly { hash: "0A".into(), schema: None });
        };
        let basis = FamilyBasis::QueryHashOnly;
        assert_eq!(found(only_hash, WorkMeasure::Elapsed), Some(QueryPart::DidTheWork { basis }));
    }

    #[test]
    fn several_queries_or_a_missing_row_say_nothing_about_one() {
        let scan = ScanFixture::healthy().query("41", "SELECT 1", |_| {}).query("42", "SELECT 2", |_| {}).admit();
        let named = |ids: &[&str]| {
            let query = |id: &&str| QueryRef { id: (*id).into(), plan_node: None, note: None };
            part_of(&scan, &ids.iter().map(query).collect::<Vec<_>>(), WorkMeasure::Elapsed)
        };
        assert_eq!(named(&["41"]), WORKED);
        for ids in [&["41", "42"][..], &["43"], &[]] {
            assert_eq!(named(ids), None);
        }
    }
}
