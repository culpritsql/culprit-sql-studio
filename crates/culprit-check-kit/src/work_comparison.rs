//! Compare per-call work only across measured adjacent intervals of an unchanged statement generation.
use culprit_model::{
    ObservationBounds, format, t,
    workload::{QueryStat, StatementTemporaryWork, StatementWorkBaseline},
};
use culprit_protocol::derived_diagnosis::responsibility::StatementPart;

// The same minimum separation used to establish a workload regression.
pub const MIN_FACTOR: f64 = 2.0;
pub const MIN_EXTRA_MS: f64 = 2.0;
pub const MIN_BASELINE_RUNS: f64 = 20.0;
pub const MIN_RECENT_RUNS: f64 = 10.0;

/// Whether each run of a statement takes much longer than before, with enough runs on both sides to say so.
pub fn got_slower(earlier_runs: f64, earlier_ms: f64, recent_runs: f64, recent_ms: f64) -> bool {
    [earlier_runs, earlier_ms, recent_runs, recent_ms].iter().all(|value| value.is_finite())
        && earlier_runs >= MIN_BASELINE_RUNS
        && recent_runs >= MIN_RECENT_RUNS
        && earlier_ms > 0.0
        && recent_ms >= earlier_ms * MIN_FACTOR
        && recent_ms - earlier_ms >= MIN_EXTRA_MS
}

/// What the runs of a statement took together. `None` is what its server doesn't count.
#[derive(Clone, Copy, Debug)]
pub struct WorkOfRuns {
    pub runs: f64,
    pub elapsed_ms: f64,
    pub locks_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub rows_read: Option<f64>,
    /// How often a run had to put something on the disk that is usually in memory.
    pub spills: Option<f64>,
}

/// So much of the additional time has to be explained.
const MOST_OF_IT: f64 = 0.5;

impl WorkOfRuns {
    /// What the runs from `during` had more of than the ones before, if that explains why each of them took longer. `None`
    /// if nothing that the server counts explains it, as with a slow disk.
    pub fn why_slower(&self, before: &Self, during: ObservationBounds) -> Option<StatementPart> {
        let per_run =
            |measure: fn(&Self) -> Option<f64>| Some([measure(before)? / before.runs, measure(self)? / self.runs]);
        let [usual, now] = per_run(|work| Some(work.elapsed_ms))?;
        let least = (now - usual) * MOST_OF_IT;
        let explains = |time: Option<[f64; 2]>| time.is_some_and(|[usual, now]| now - usual >= least);
        if least <= 0.0 {
            return None;
        }
        if explains(per_run(|work| work.locks_ms)) {
            return Some(StatementPart::WaitedForLocks(during));
        }
        // With as many rows more, the same work takes that much longer.
        let rows = per_run(|work| work.rows_read).map(|[before, now]| [usual, usual * now / before.max(1.0)]);
        let spills = per_run(|work| work.spills).is_some_and(|[before, now]| now - before >= MOST_OF_IT);
        (explains(per_run(|work| work.cpu_ms)) || explains(rows) || spills).then_some(StatementPart::DidTheWork)
    }
}

pub struct WorkComparison<'a> {
    before: &'a StatementWorkBaseline,
    after: &'a QueryStat,
    old_rate: f64,
    new_rate: f64,
}

impl<'a> WorkComparison<'a> {
    pub fn workers(query: &'a QueryStat) -> Option<Self> {
        let previous = query.costs.as_ref()?.preceding_work.as_ref()?;
        let (old_requested, old_launched) = previous.parallel_workers.as_ref()?.counts()?;
        let (new_requested, new_launched) = query.costs.as_ref()?.parallel_workers.as_ref()?.counts()?;
        Self::increased(query, previous, old_requested - old_launched, new_requested - new_launched)
    }

    pub fn written_blocks(query: &'a QueryStat) -> Option<Self> {
        let previous = query.costs.as_ref()?.preceding_work.as_ref()?;
        let blocks = |work: &StatementTemporaryWork| match work {
            StatementTemporaryWork::BlockIo { written_blocks, bytes_per_block, .. } => {
                Some((written_blocks.as_ref()?.get(), (*bytes_per_block)?))
            }
            _ => None,
        };
        let (old, old_size) = blocks(previous.temporary_work.as_ref()?)?;
        let (new, new_size) = blocks(query.temporary_work.as_ref()?)?;
        if old_size != new_size {
            return None;
        }
        Self::increased(query, previous, old, new)
    }

    fn increased(after: &'a QueryStat, before: &'a StatementWorkBaseline, old: u64, new: u64) -> Option<Self> {
        if !got_slower(before.executions, before.mean_time_ms, after.executions, after.mean_time_ms) {
            return None;
        }
        let old_rate = old as f64 / before.executions;
        let new_rate = new as f64 / after.executions;
        // The displayed rates must still distinguish the two measurements at three decimal places.
        ((new_rate * 1000.0).round() > (old_rate * 1000.0).round()).then_some(Self {
            before,
            after,
            old_rate,
            new_rate,
        })
    }
    pub fn describe(&self, measure: &str) -> String {
        t!(
            "check.work_comparison.measured",
            from = format::moment(&self.before.from),
            until = format::moment(&self.before.until),
            old_ms = format::duration(self.before.mean_time_ms),
            new_ms = format::duration(self.after.mean_time_ms),
            old_calls = format::count(self.before.executions),
            new_calls = format::count(self.after.executions),
            measure = measure,
            old_rate = format::digits(format!("{:.3}", self.old_rate)),
            new_rate = format::digits(format!("{:.3}", self.new_rate))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::WorkComparison;
    use culprit_model::Counter;
    use culprit_model::workload::{QueryCosts, QueryStat, StatementTemporaryWork, StatementWorkBaseline};

    #[test]
    fn slower_calls_need_both_run_counts_and_both_the_relative_and_absolute_increase() {
        use super::got_slower;

        assert!(got_slower(20.0, 2.0, 10.0, 4.0));
        assert!(!got_slower(19.0, 2.0, 10.0, 4.0));
        assert!(!got_slower(20.0, 2.0, 9.0, 4.0));
        assert!(!got_slower(20.0, 0.0, 10.0, 4.0));
        assert!(!got_slower(20.0, 10.0, 10.0, 15.0), "less than double");
        assert!(!got_slower(20.0, 0.5, 10.0, 1.0), "less than two milliseconds slower");
        assert!(!got_slower(20.0, 2.0, 10.0, f64::INFINITY));
    }

    #[test]
    fn a_slower_statement_did_more_or_waited_for_locks_or_nobody_knows() {
        use super::{ObservationBounds, StatementPart, WorkOfRuns};

        let during = ObservationBounds::new("2020-01-01T10:00:00Z", "2020-01-01T11:00:00Z").unwrap();
        // Ten runs of 100 ms, and then ten of 300 ms.
        let work = |elapsed_ms| WorkOfRuns {
            runs: 10.0,
            elapsed_ms,
            locks_ms: Some(0.0),
            cpu_ms: Some(500.0),
            rows_read: Some(1_000.0),
            spills: Some(0.0),
        };
        let (before, now) = (work(1_000.0), work(3_000.0));
        let why = |now: WorkOfRuns| now.why_slower(&before, during);
        let own = Some(StatementPart::DidTheWork);
        let locks = Some(StatementPart::WaitedForLocks(during));
        assert_eq!(why(now), None, "it waited for something that the server doesn't count");
        assert_eq!(why(WorkOfRuns { locks_ms: Some(1_000.0), ..now }), locks, "half of the additional time");
        assert_eq!(why(WorkOfRuns { locks_ms: Some(990.0), ..now }), None);
        assert_eq!(why(WorkOfRuns { cpu_ms: Some(1_500.0), ..now }), own);
        assert_eq!(why(WorkOfRuns { cpu_ms: Some(1_490.0), ..now }), None);
        assert_eq!(why(WorkOfRuns { rows_read: Some(2_000.0), ..now }), own, "twice the rows are 100 ms more");
        assert_eq!(why(WorkOfRuns { rows_read: Some(1_990.0), ..now }), None);
        assert_eq!(why(WorkOfRuns { spills: Some(5.0), ..now }), own, "every second run");
        assert_eq!(why(WorkOfRuns { spills: Some(4.0), ..now }), None);
        assert_eq!(why(WorkOfRuns { locks_ms: Some(1_000.0), rows_read: Some(9_000.0), ..now }), locks);
        let uncounted = WorkOfRuns { locks_ms: None, cpu_ms: None, rows_read: None, spills: None, ..now };
        assert_eq!(why(uncounted), None);
        assert_eq!(why(WorkOfRuns { cpu_ms: Some(1_500.0), ..before }), None, "it isn't slower");
        // One run that read nothing says nothing about how long a row takes.
        let nothing = WorkOfRuns { rows_read: Some(0.0), ..before };
        assert_eq!(WorkOfRuns { rows_read: Some(10.0), ..now }.why_slower(&nothing, during), None);
    }

    #[test]
    fn a_shared_comparison_keeps_its_timestamps() {
        let baseline = StatementWorkBaseline {
            from: "2020-01-01T10:00:00Z".into(),
            until: "2020-01-01T11:00:00Z".into(),
            executions: 30.0,
            mean_time_ms: 10.0,
            temporary_work: Some(StatementTemporaryWork::BlockIo {
                source: "pg_stat_statements".into(),
                read_blocks: None,
                written_blocks: Some(Counter::new(30)),
                bytes_per_block: Some(8192),
                read_time_ms: None,
                write_time_ms: None,
            }),
            parallel_workers: None,
        };
        let query = QueryStat {
            recompile_on_execution: None,
            text_is_cut: false,
            native_identity: None,
            native_plan_identity: None,
            statement: None,
            requests: None,
            resolved_write_target: None,
            id: "q1".into(),
            query_hash: None,
            text: "SELECT 1".into(),
            parameters: None,
            object_name: None,
            executions: 20.0,
            total_time_ms: 1600.0,
            mean_time_ms: 80.0,
            max_time_ms: None,
            stddev_time_ms: None,
            cpu_time_ms: None,
            rows: None,
            logical_reads: None,
            physical_reads: None,
            temporary_work: Some(StatementTemporaryWork::BlockIo {
                source: "pg_stat_statements".into(),
                read_blocks: None,
                written_blocks: Some(Counter::new(400)),
                bytes_per_block: Some(8192),
                read_time_ms: None,
                write_time_ms: None,
            }),
            first_seen: None,
            last_seen: None,
            plans: vec![],
            variant_family: None,
            plan: None,
            waits: vec![],
            waits_coverage: None,
            trend: None,
            spread: None,
            costs: Some(QueryCosts { preceding_work: Some(Box::new(baseline)), ..Default::default() }),
            rows_affected: None,
            plan_id: None,
            plan_history: None,
        };
        let cmp = WorkComparison::written_blocks(&query).expect("comparison");
        let mut msg = culprit_model::i18n::recipe(|| cmp.describe(&culprit_model::t!("check.work_comparison.blocks")));
        culprit_model::redact::redact_recorded_message(&mut msg, &|_| "…".into());
        let rendered = msg.render();
        assert!(
            rendered.contains("2020-01-01T10:00:00Z") && rendered.contains("2020-01-01T11:00:00Z"),
            "valid comparison timestamps must survive redaction: {rendered}"
        );
        assert!(
            rendered.contains("30 calls averaged 10 ms") && rendered.contains("20 calls averaged 80 ms"),
            "measured counts and durations must survive redaction: {rendered}"
        );
        assert!(
            rendered.contains("Temporary blocks written per call") && !rendered.contains("[redacted]"),
            "registered work-comparison measure key must render cleanly: {rendered}"
        );
    }
}
