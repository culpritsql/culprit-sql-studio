//! Whether a statement did the work that it is named for, or only had the trouble. The same for the findings of a scan, for
//! those of the collector and for its incidents.
use crate::Scan;
use culprit_model::{
    WaitClass,
    finding::{QueryPart, QueryRef},
    workload::{
        QueryStat, Workload,
        family::{FamilyBasis, StatementId, WorkExtent},
        share::{RecordedShare, ShareOf, WorkMeasure},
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

/// What the row of the one query says that a finding names.
pub(crate) struct FoundWork {
    pub part: QueryPart,
    /// Only if the finding is about its run time, because a scan has no whole for every kind of work.
    pub run_time: Option<RecordedShare>,
}

/// `None` without a row of the one query, or if the finding has several of them.
pub(crate) fn found_in(scan: &Scan<'_>, queries: &[QueryRef], measure: WorkMeasure) -> Option<FoundWork> {
    let [only] = queries else { return None };
    let workload = scan.base().fields().workload.as_ref()?;
    let query = workload.queries.iter().find(|query| query.id == only.id)?;
    let part = part(query, measure);
    // A counter row measures work even if several SQL texts could have its hash.
    // The part keeps the quality of that match for the verdict about the SQL.
    let did_it = matches!(part, QueryPart::DidTheWork { .. });
    let run_time = (did_it && measure == WorkMeasure::Elapsed).then(|| share_of_run_time(workload, query)).flatten();
    Some(FoundWork { part, run_time })
}

/// `None` if the finding gives another share than the one of these two totals, if another query is the same statement, or
/// if nobody knows from when to when the source counted.
fn share_of_run_time(workload: &Workload, query: &QueryStat) -> Option<RecordedShare> {
    let is_whole = query.statement.is_none()
        || workload.queries.iter().filter(|other| other.statement == query.statement).count() == 1;
    if !is_whole || workload.scans_of(query).is_some() || workload.share_weight(query) < 1.0 {
        return None;
    }
    let lost_entries = workload.eviction_rounds.is_some_and(|rounds| rounds.get() > 0);
    let lost_time = workload.untracked_time_ms.is_some_and(|lost| lost > 0.0);
    let extent = |lost| if lost { WorkExtent::AtLeast } else { WorkExtent::Exact };
    let share = RecordedShare {
        measure: WorkMeasure::Elapsed,
        own: query.total_time_ms,
        own_extent: extent(lost_entries),
        of: ShareOf::RecordedStatements,
        whole: workload.total_time_ms,
        whole_extent: extent(lost_entries || lost_time),
        whole_unread: None,
        from: workload.window_start.clone()?,
        until: workload.window_end.clone()?,
        periods: 1,
        expected_periods: 1,
        calls: Some(query.executions),
        also_in_callers: false,
        earlier: None,
    };
    share.is_valid().then_some(share)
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

    fn one() -> QueryRef {
        QueryRef { id: "41".into(), plan_node: None, note: None }
    }

    fn found(change: impl FnOnce(&mut QueryStat), measure: WorkMeasure) -> Option<QueryPart> {
        let scan = ScanFixture::healthy().query("41", "SELECT 1", change).admit();
        found_in(&scan.scan(), &[one()], measure).map(|found| found.part)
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

    /// The case says the same share as the title, so there is none where the two could differ.
    #[test]
    fn a_finding_about_run_time_gets_its_share_of_all_recorded_run_time() {
        let share = |scan: ScanFixture, measure| found_in(&scan.admit().scan(), &[one()], measure).unwrap().run_time;
        let scan = || {
            let taking = |ms: f64| move |query: &mut QueryStat| query.total_time_ms = ms;
            ScanFixture::healthy().query("41", "SELECT 1", taking(300.0)).query("42", "SELECT 2", taking(100.0))
        };
        let known = share(scan(), WorkMeasure::Elapsed).unwrap();
        assert_eq!((known.own, known.whole, known.calls), (300.0, 400.0, Some(1_000.0)));
        assert_eq!((known.own_extent, known.whole_extent), (WorkExtent::Exact, WorkExtent::Exact));
        assert_eq!((known.from.as_str(), known.until.as_str()), (ScanFixture::WINDOW_START, ScanFixture::TAKEN_AT));
        assert_eq!(share(scan(), WorkMeasure::Rows), None, "a scan has no whole for it");

        let lost = share(scan().workload(|all| all.untracked_time_ms = Some(50.0)), WorkMeasure::Elapsed).unwrap();
        assert_eq!((lost.own_extent, lost.whole_extent), (WorkExtent::Exact, WorkExtent::AtLeast));
        let undated = scan().workload(|all| all.window_start = None);
        let one_statement = scan().workload(|all| {
            let hash = || Some(StatementId::Text { schema: "app".into(), text_digest: "0A".into() });
            all.queries.iter_mut().for_each(|query| query.statement = hash());
        });
        for unknown in [undated, one_statement] {
            assert_eq!(share(unknown, WorkMeasure::Elapsed), None);
        }
    }

    #[test]
    fn a_distinct_definition_has_a_share_until_it_needs_weighting() {
        let row = |digest: &'static str| {
            move |query: &mut QueryStat| {
                query.statement = Some(StatementId::Text { schema: "app".into(), text_digest: digest.into() });
                query.first_seen = Some(ScanFixture::WINDOW_START.into());
            }
        };
        let fixture = || {
            ScanFixture::healthy().query("41", "SELECT 1", row("0A")).query("42", "SELECT 2", row("0B")).query(
                "43",
                "SELECT 3",
                row("0C"),
            )
        };
        let share =
            |scan: ScanFixture| found_in(&scan.admit().scan(), &[one()], WorkMeasure::Elapsed).unwrap().run_time;
        let complete =
            share(fixture().workload(|all| all.eviction_rounds = Some(culprit_model::Counter::new(0)))).unwrap();
        assert_eq!((complete.own_extent, complete.whole_extent), (WorkExtent::Exact, WorkExtent::Exact));
        let lost = share(fixture().workload(|all| all.eviction_rounds = Some(culprit_model::Counter::new(1)))).unwrap();
        assert_eq!((lost.own_extent, lost.whole_extent), (WorkExtent::AtLeast, WorkExtent::AtLeast));
        let weighted = fixture().workload(|all| all.hourly_time_ms = Some(all.total_time_ms * 2.0));
        assert!(share(weighted).is_none());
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
    fn one_hash_can_have_a_measured_share_without_proving_which_sql_ran() {
        let hash = || Some(StatementId::HashOnly { hash: "0A".into(), schema: None });
        let scan = || {
            ScanFixture::healthy().query("41", "SELECT 1", |query| {
                query.statement = hash();
                query.total_time_ms = 300.0;
            })
        };
        let named = |same| {
            let admitted = scan()
                .query("42", "SELECT 2", |query| {
                    query.total_time_ms = 100.0;
                    if same {
                        query.statement = hash();
                    }
                })
                .admit();
            found_in(&admitted.scan(), &[one()], WorkMeasure::Elapsed).unwrap()
        };
        let single = named(false);
        assert_eq!(single.part, QueryPart::DidTheWork { basis: FamilyBasis::QueryHashOnly });
        let share = single.run_time.unwrap();
        assert_eq!((share.own, share.whole), (300.0, 400.0));
        assert!(named(true).run_time.is_none(), "one row cannot stand for a family of two");
    }

    #[test]
    fn several_queries_or_a_missing_row_say_nothing_about_one() {
        let scan = ScanFixture::healthy().query("41", "SELECT 1", |_| {}).query("42", "SELECT 2", |_| {}).admit();
        let named = |ids: &[&str]| {
            let query = |id: &&str| QueryRef { id: (*id).into(), plan_node: None, note: None };
            found_in(&scan.scan(), &ids.iter().map(query).collect::<Vec<_>>(), WorkMeasure::Elapsed)
                .map(|found| found.part)
        };
        assert_eq!(named(&["41"]), WORKED);
        for ids in [&["41", "42"][..], &["43"], &[]] {
            assert_eq!(named(ids), None);
        }
    }
}
