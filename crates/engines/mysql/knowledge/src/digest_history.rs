//! Continuity and regression thresholds for one native statement digest lifetime.
use crate::{diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
    work_comparison::{MIN_RECENT_RUNS, WorkOfRuns, got_slower},
};
use culprit_model::{Counter, NativeQueryIdentity, ObservationBounds, StateSourceCoverage, UtcInstant};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity,
    derived_diagnosis::responsibility::StatementPart,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

pub use crate::workload::SUMMARY as MYSQL_DIGEST_SOURCE;

mod choice;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use choice::KINDS;
pub use choice::{CountedDigests, DigestEntry, DigestList, DigestOverview, LIMITS, LeastWork};
pub(crate) use choice::{LEADING_PLACES, TOOK, counting_since, took_until_the_last};
mod reading;
pub use reading::{DigestDefinition, LOCK_TIME_METRIC, shown};
mod report;
pub const MYSQL_DIGEST_CAPTURE: &str = "mysql-performance_schema.events_statements_summary_by_digest";

/// The native digest table belongs to a database target, including when its execution member is unknown.
pub fn is_capture_origin(target: &culprit_protocol::CollectionTarget, source: &str) -> bool {
    source == MYSQL_DIGEST_CAPTURE && target.database().is_some_and(|db| db.engine == crate::ID)
}

pub const ROWS_EXAMINED_KEY: &str = "mysql.rows-examined";

mod frame;
pub use frame::{DigestOriginal, MysqlDigestFrame};

/// Whether the read ended in good order. What a listed digest did is exact, even if the server or the read had no room for
/// others.
pub(crate) fn reads_digests(sources: &[StateSourceCoverage]) -> bool {
    matches!(sources, [coverage] if coverage.source == MYSQL_DIGEST_SOURCE
        && coverage.error_code.is_none() && coverage.stopped.is_none())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlDigestReading {
    pub observed_at: UtcInstant,
    pub executions: Counter,
    pub elapsed_picoseconds: Counter,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub disk_tables: Option<Counter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rows_examined: Option<Counter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sort_merge_passes: Option<Counter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub lock_picoseconds: Option<Counter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cpu_picoseconds: Option<Counter>,
    pub reference: DiagnosticEvidenceRef,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlDigestRegression {
    pub digest: NativeQueryIdentity,
    pub start: MysqlDigestReading,
    pub middle: MysqlDigestReading,
    pub end: MysqlDigestReading,
}

struct DigestWork {
    executions: u64,
    elapsed_ps: u64,
    disk_tables: Option<u64>,
    rows_examined: Option<u64>,
    sort_merge_passes: Option<u64>,
    lock_ps: Option<u64>,
    cpu_ps: Option<u64>,
}
impl DigestWork {
    fn between(start: &MysqlDigestReading, end: &MysqlDigestReading) -> Option<Self> {
        let delta = |earlier: Counter, later: Counter| later.get().checked_sub(earlier.get());
        // Missing instrumentation is unknown. A backwards counter on two observed endpoints breaks continuity.
        let optional_delta = |before: Option<Counter>, after: Option<Counter>| match before.zip(after) {
            Some((a, b)) => delta(a, b).map(Some),
            None => Some(None),
        };
        let clocks = ObservationBounds::new(start.observed_at.as_str(), end.observed_at.as_str())?;
        (clocks.has_positive_duration()
            && clocks.duration_at_most(culprit_protocol::MAX_COUNTER_HISTORY_SPAN)
            && start.reference.source_scope_id == end.reference.source_scope_id
            && start.reference.capture != end.reference.capture)
            .then_some(())?;
        Some(Self {
            executions: delta(start.executions, end.executions)?,
            elapsed_ps: delta(start.elapsed_picoseconds, end.elapsed_picoseconds)?,
            disk_tables: optional_delta(start.disk_tables, end.disk_tables)?,
            rows_examined: optional_delta(start.rows_examined, end.rows_examined)?,
            sort_merge_passes: optional_delta(start.sort_merge_passes, end.sort_merge_passes)?,
            lock_ps: optional_delta(start.lock_picoseconds, end.lock_picoseconds)?,
            cpu_ps: optional_delta(start.cpu_picoseconds, end.cpu_picoseconds)?,
        })
    }
    fn regressed_from(&self, baseline: &Self) -> bool {
        got_slower(baseline.executions as f64, baseline.mean_ms(), self.executions as f64, self.mean_ms())
    }

    fn more_disk_tables_per_call(&self, base: &Self) -> bool {
        self.disk_tables.zip(base.disk_tables).is_some_and(|(after, before)| {
            u128::from(after) * u128::from(base.executions) > u128::from(before) * u128::from(self.executions)
        })
    }

    fn of_all_runs(&self) -> WorkOfRuns {
        let ms = |picoseconds: u64| picoseconds as f64 / 1e9;
        let spills = [self.disk_tables, self.sort_merge_passes].into_iter().flatten().reduce(u64::saturating_add);
        WorkOfRuns {
            runs: self.executions as f64,
            elapsed_ms: ms(self.elapsed_ps),
            locks_ms: self.lock_ps.map(ms),
            cpu_ms: self.cpu_ps.map(ms),
            rows_read: self.rows_examined.map(|rows| rows as f64),
            spills: spills.map(|times| times as f64),
        }
    }

    fn mean_time(&self) -> MessageValue {
        MessageValue::Duration(self.mean_ms())
    }

    fn mean_ms(&self) -> f64 {
        self.elapsed_ps as f64 / self.executions as f64 / 1e9
    }
}

impl DeclaredCase for MysqlDigestRegression {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::STATEMENT_COUNTERS,
        asks: Asks::OwnReport,
        limit: IncidentLimit::SLOWER,
        responsible: culprit_check_kit::who::SLOWER_STATEMENT,
        names: &[Names::Statement(Self::part_of_the_statement)],
        // A statement can stay slow.
        over: IncidentRecovery::Compared(AfterRestart::GoesOn),
        shown_by: |regression| regression.windows().map(|_| regression.more_time()),
        words: CaseWords { title: Self::title, next_step: Self::guidance, verify: Self::verification },
    };
}

impl IncidentCase for MysqlDigestRegression {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::Digests
    }

    /// One row has the counters of many statements, and the next read can have this one in another row.
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(MYSQL_DIGEST_SOURCE)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.end.reference.is_of(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.digest.query_id, self.schema().unwrap_or_default()])
    }

    fn statement(&self) -> Option<&NativeQueryIdentity> {
        Some(&self.digest)
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.work_beside_the_time()
    }
}

impl MysqlDigestRegression {
    fn guidance(&self) -> Message {
        message!("incident.mysql.digest.action")
    }

    fn verification(&self) -> Message {
        message!("incident.mysql.digest.verify")
    }

    fn windows(&self) -> Option<(DigestWork, DigestWork)> {
        let birth = digest_birth(&self.digest)?;
        let first = self.start.observed_at.datetime();
        // MariaDB can report FIRST_SEEN at whole-second precision. A truncate and recreation
        // during the first sample's second could otherwise look like one continuing entry.
        if birth / 1_000_000 >= u64::try_from(first.timestamp()).ok()?
            || self.start.reference.capture == self.end.reference.capture
            || ![&self.start, &self.middle, &self.end].into_iter().all(MysqlDigestReading::is_recorded)
        {
            return None;
        }
        let baseline = DigestWork::between(&self.start, &self.middle)?;
        let recent = DigestWork::between(&self.middle, &self.end)?;
        recent.regressed_from(&baseline).then_some((baseline, recent))
    }
    pub fn is_valid(&self) -> bool {
        self.windows().is_some()
    }

    fn part_of_the_statement(&self) -> Option<StatementPart> {
        let (usual, recent) = self.windows()?;
        let slow = ObservationBounds::new(self.middle.observed_at.as_str(), self.end.observed_at.as_str())?;
        recent.of_all_runs().why_slower(&usual.of_all_runs(), slow)
    }

    pub fn schema(&self) -> Option<&str> {
        self.digest.qualifiers.get("schema").map(String::as_str)
    }

    /// Whether the statement is as fast again as it was before the incident. `None` if it hasn't run often enough since.
    fn is_over(&self, before: &MysqlDigestReading, now: &MysqlDigestReading) -> Option<bool> {
        let usual = DigestWork::between(&self.start, &self.middle)?;
        let recent = DigestWork::between(before, now)?;
        (recent.executions as f64 >= MIN_RECENT_RUNS).then(|| !recent.regressed_from(&usual))
    }

    /// How much more time the later runs took than as many of the earlier ones.
    fn more_time(&self) -> Extent {
        let Some((baseline, recent)) = self.windows() else { return Extent::default() };
        let usual = baseline.elapsed_ps as f64 / baseline.executions as f64 * recent.executions as f64;
        let more = Duration::from_secs_f64((recent.elapsed_ps as f64 - usual).max(0.0) / 1e12);
        let window = (self.end.observed_at.datetime() - self.middle.observed_at.datetime()).to_std();
        window.map_or_else(|_| Extent::default(), |window| Extent::more_in_an_hour(more, window))
    }

    fn title(&self) -> Message {
        let Some((baseline, recent)) = self.windows() else { return Message::paragraph(Vec::new()) };
        let before = baseline.mean_time();
        let after = recent.mean_time();
        let digest = MessageValue::name(&self.digest.query_id);
        if recent.more_disk_tables_per_call(&baseline) {
            message!("incident.mysql.digest.regression.disk", digest = digest, before = before, after = after)
        } else {
            message!("incident.mysql.digest.regression", digest = digest, before = before, after = after)
        }
    }

    fn work_beside_the_time(&self) -> Vec<Message> {
        let Some((base, recent)) = self.windows() else { return vec![] };
        let mut details = vec![message!(
            "incident.mysql.digest.windows",
            from = MessageValue::Timestamp(self.start.observed_at.to_string()),
            middle = MessageValue::Timestamp(self.middle.observed_at.to_string()),
            until = MessageValue::Timestamp(self.end.observed_at.to_string()),
            baseline_calls = MessageValue::Digits(base.executions.to_string()),
            recent_calls = MessageValue::Digits(recent.executions.to_string())
        )];
        let counts = |a: Option<u64>, b: Option<u64>| {
            a.zip(b).map(|(a, b)| (MessageValue::Digits(a.to_string()), MessageValue::Digits(b.to_string())))
        };
        if let Some((a, b)) = counts(base.disk_tables, recent.disk_tables) {
            details.push(message!("incident.mysql.digest.disk_tables", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.rows_examined, recent.rows_examined) {
            details.push(message!("incident.mysql.digest.rows_examined", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.sort_merge_passes, recent.sort_merge_passes) {
            details.push(message!("incident.mysql.digest.sort_merge_passes", before = a, after = b));
        }
        let per_run = |picoseconds: Option<u64>, runs: u64| Some(picoseconds? as f64 / runs as f64 / 1e9);
        let times = |usual, now| {
            let (usual, now) = (per_run(usual, base.executions)?, per_run(now, recent.executions)?);
            Some((MessageValue::Duration(usual), MessageValue::Duration(now)))
        };
        if let Some((a, b)) = times(base.lock_ps, recent.lock_ps) {
            details.push(message!("incident.mysql.digest.lock_time", before = a, after = b));
        }
        if let Some((a, b)) = times(base.cpu_ps, recent.cpu_ps) {
            details.push(message!("incident.mysql.digest.cpu_time", before = a, after = b));
        }
        details
    }
}

impl MysqlDigestReading {
    /// A record has the counters of several digests, so its key doesn't name this one.
    fn is_recorded(&self) -> bool {
        self.reference.is_valid()
            && matches!(&self.reference.native_key,
            NativeRecordIdentity::Operational { source, .. } if source == MYSQL_DIGEST_SOURCE)
    }
}

pub(crate) fn matches_schema(identity: &NativeQueryIdentity, database: &str) -> bool {
    identity.is_valid()
        && crate::workload::native_digest(&identity.query_id)
        && identity.qualifiers.get("schema").is_some_and(|schema| schema == database && !schema.is_empty())
        && (identity.qualifiers.len() == 1 || digest_birth(identity).is_some())
}

pub fn digest_birth(digest: &NativeQueryIdentity) -> Option<u64> {
    let birth = digest.qualifiers.get("first_seen_us")?;
    (crate::workload::native_digest(&digest.query_id)
        && digest.qualifiers.len() == 2
        && digest.qualifiers.contains_key("schema")
        && Counter::parse(birth).is_ok_and(|value| value.get() > 0))
    .then(|| birth.parse().ok())
    .flatten()
}

#[cfg(test)]
mod tests;
