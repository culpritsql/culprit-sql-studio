//! Compare per-call work only across measured adjacent intervals of an unchanged statement generation.
use culprit_model::{format, t};

use culprit_model::workload::{QueryStat, StatementTemporaryWork, StatementWorkBaseline};

// The same minimum separation used to establish a workload regression.
pub const MIN_FACTOR: f64 = 2.0;
pub const MIN_EXTRA_MS: f64 = 2.0;
pub const MIN_BASELINE_RUNS: f64 = 20.0;
pub const MIN_RECENT_RUNS: f64 = 10.0;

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
        // Count and latency floors are shared with the workload regression check.
        if !before.executions.is_finite()
            || !after.executions.is_finite()
            || !before.mean_time_ms.is_finite()
            || !after.mean_time_ms.is_finite()
            || before.executions < MIN_BASELINE_RUNS
            || after.executions < MIN_RECENT_RUNS
            || before.mean_time_ms <= 0.0
            || after.mean_time_ms < before.mean_time_ms * MIN_FACTOR
            || after.mean_time_ms - before.mean_time_ms < MIN_EXTRA_MS
        {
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
            from = &self.before.from,
            until = &self.before.until,
            old_ms = format::duration(self.before.mean_time_ms),
            new_ms = format::duration(self.after.mean_time_ms),
            old_calls = format::count(self.before.executions),
            new_calls = format::count(self.after.executions),
            measure = measure,
            old_rate = format::digits(format!("{:.3}", self.old_rate)),
            new_rate = format::digits(format!("{:.3}", self.new_rate))
        )
    }

    pub fn describe_message(&self, measure: culprit_model::i18n::Message) -> culprit_model::i18n::Message {
        use culprit_model::i18n::MessageValue;
        culprit_model::message!(
            "check.work_comparison.measured",
            from = MessageValue::Timestamp(self.before.from.clone()),
            until = MessageValue::Timestamp(self.before.until.clone()),
            old_ms = MessageValue::Duration(self.before.mean_time_ms),
            new_ms = MessageValue::Duration(self.after.mean_time_ms),
            old_calls = MessageValue::Count(self.before.executions),
            new_calls = MessageValue::Count(self.after.executions),
            measure = measure,
            old_rate = MessageValue::Digits(format!("{:.3}", self.old_rate)),
            new_rate = MessageValue::Digits(format!("{:.3}", self.new_rate))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::WorkComparison;
    use culprit_model::Counter;
    use culprit_model::workload::{QueryCosts, QueryStat, StatementTemporaryWork, StatementWorkBaseline};

    #[test]
    fn describe_message_preserves_valid_timestamps_through_redaction_r44b_l4() {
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
            native_identity: None,
            native_plan_identity: None,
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
        let mut msg = cmp.describe_message(culprit_model::message!("check.work_comparison.blocks"));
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
