//! Continuity and regression thresholds for one native statement digest lifetime.
use culprit_model::{
    Counter, MeasurementScope, NativeQueryIdentity, ObservationBounds, StateSourceCoverage, parse_utc_instant,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::workload::SUMMARY as MYSQL_DIGEST_SOURCE;

mod reading;
pub use reading::{DigestCounters, DigestDefinition, LOCK_TIME_METRIC};
pub const MYSQL_DIGEST_CAPTURE: &str = "mysql-performance_schema.events_statements_summary_by_digest";

/// The native digest table belongs to a database target, including when its execution member is unknown.
pub fn is_capture_origin(target: &culprit_protocol::CollectionTarget, source: &str) -> bool {
    source == MYSQL_DIGEST_CAPTURE && target.database().is_some_and(|db| db.engine == crate::ID)
}

pub const ROWS_EXAMINED_KEY: &str = "mysql.rows-examined";

/// Required and optional native totals of one original statement digest.
pub enum DigestCounter {
    Executions,
    ElapsedPicoseconds,
    DiskTables,
    RowsExamined,
    SortMergePasses,
}

pub fn complete_digest_capture(sources: &[StateSourceCoverage]) -> bool {
    matches!(sources, [coverage] if coverage.source == MYSQL_DIGEST_SOURCE
        && coverage.complete_scope && coverage.error_code.is_none() && coverage.stopped.is_none())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlDigestReading {
    pub observed_at: String,
    pub executions: String,
    pub elapsed_picoseconds: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub disk_tables: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rows_examined: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sort_merge_passes: Option<String>,
    pub reference: DiagnosticEvidenceRef,
}

impl MysqlDigestReading {
    pub fn from_original<'a>(
        source: &str,
        scope: MeasurementScope,
        identity: &NativeQueryIdentity,
        schema: &str,
        observed_at: &str,
        reference: &DiagnosticEvidenceRef,
        total: impl Fn(DigestCounter) -> Option<&'a str>,
    ) -> Option<Self> {
        if source != MYSQL_DIGEST_SOURCE
            || scope != MeasurementScope::Database
            || identity.qualifiers.get("schema").map(String::as_str) != Some(schema)
        {
            return None;
        }
        digest_birth(identity)?;
        let exact = |kind| {
            let value = total(kind)?;
            Counter::parse(value).ok().map(|_| value.to_owned())
        };
        Some(Self {
            observed_at: observed_at.into(),
            reference: reference.clone(),
            executions: exact(DigestCounter::Executions)?,
            elapsed_picoseconds: exact(DigestCounter::ElapsedPicoseconds)?,
            disk_tables: exact(DigestCounter::DiskTables),
            rows_examined: exact(DigestCounter::RowsExamined),
            sort_merge_passes: exact(DigestCounter::SortMergePasses),
        })
    }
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
}
impl DigestWork {
    fn between(start: &MysqlDigestReading, end: &MysqlDigestReading) -> Option<Self> {
        let delta = |earlier: &str, later: &str| later.parse::<u64>().ok()?.checked_sub(earlier.parse().ok()?);
        // Missing instrumentation is unknown. A backwards counter on two observed endpoints breaks continuity.
        let optional_delta = |before: &Option<String>, after: &Option<String>| match before.as_ref().zip(after.as_ref())
        {
            Some((a, b)) => delta(a, b).map(Some),
            None => Some(None),
        };
        let clocks = ObservationBounds::new(&start.observed_at, &end.observed_at)?;
        (clocks.has_positive_duration()
            && clocks.duration_at_most(culprit_protocol::MAX_COUNTER_HISTORY_SPAN)
            && start.reference.source_scope_id == end.reference.source_scope_id
            && start.reference.capture != end.reference.capture)
            .then_some(())?;
        Some(Self {
            executions: delta(&start.executions, &end.executions)?,
            elapsed_ps: delta(&start.elapsed_picoseconds, &end.elapsed_picoseconds)?,
            disk_tables: optional_delta(&start.disk_tables, &end.disk_tables)?,
            rows_examined: optional_delta(&start.rows_examined, &end.rows_examined)?,
            sort_merge_passes: optional_delta(&start.sort_merge_passes, &end.sort_merge_passes)?,
        })
    }
    fn regressed_from(&self, baseline: &Self) -> bool {
        const MIN_BASELINE_CALLS: u64 = 20;
        const MIN_RECENT_CALLS: u64 = 10;
        const MIN_ADDED_PS_PER_CALL: u128 = 2_000_000_000;
        if baseline.executions < MIN_BASELINE_CALLS || self.executions < MIN_RECENT_CALLS || baseline.elapsed_ps == 0 {
            return false;
        }
        let earlier = u128::from(baseline.elapsed_ps) * u128::from(self.executions);
        let recent = u128::from(self.elapsed_ps) * u128::from(baseline.executions);
        let call_pairs = u128::from(self.executions) * u128::from(baseline.executions);
        recent / 2 >= earlier && (recent - earlier) / call_pairs >= MIN_ADDED_PS_PER_CALL
    }

    fn more_disk_tables_per_call(&self, base: &Self) -> bool {
        self.disk_tables.zip(base.disk_tables).is_some_and(|(after, before)| {
            u128::from(after) * u128::from(base.executions) > u128::from(before) * u128::from(self.executions)
        })
    }

    fn mean_time(&self) -> String {
        culprit_model::format::duration(self.elapsed_ps as f64 / self.executions as f64 / 1e9)
    }
}

impl MysqlDigestRegression {
    pub fn confirms_after(&self, reading: Option<(&NativeQueryIdentity, MysqlDigestReading)>) -> bool {
        reading.is_some_and(|(digest, point)| digest == &self.digest && point == self.end)
    }

    pub fn guidance(&self) -> String {
        culprit_model::t!("incident.mysql.digest.action")
    }

    pub fn verification(&self) -> String {
        culprit_model::t!("incident.mysql.digest.verify")
    }

    fn windows(&self) -> Option<(DigestWork, DigestWork)> {
        let birth = digest_birth(&self.digest)?;
        let key = self.digest.statement_counter_key().ok()?;
        let first = parse_utc_instant(&self.start.observed_at).ok()?;
        // MariaDB can report FIRST_SEEN at whole-second precision. A truncate and recreation
        // during the first sample's second could otherwise look like one continuing entry.
        if birth / 1_000_000 >= u64::try_from(first.timestamp()).ok()?
            || self.start.reference.capture == self.end.reference.capture
            || [&self.start, &self.middle, &self.end].iter().any(|p| !p.matches_key(&key))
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

    pub fn title(&self) -> String {
        let Some((baseline, recent)) = self.windows() else { return String::new() };
        let before = baseline.mean_time();
        let after = recent.mean_time();
        if recent.more_disk_tables_per_call(&baseline) {
            culprit_model::t!(
                "incident.mysql.digest.regression.disk",
                digest = &self.digest.query_id,
                before = before,
                after = after
            )
        } else {
            culprit_model::t!(
                "incident.mysql.digest.regression",
                digest = &self.digest.query_id,
                before = before,
                after = after
            )
        }
    }

    pub fn recorded_details(&self) -> Vec<String> {
        let Some((base, recent)) = self.windows() else { return vec![] };
        let mut details = vec![culprit_model::t!(
            "incident.mysql.digest.windows",
            from = &self.start.observed_at,
            middle = &self.middle.observed_at,
            until = &self.end.observed_at,
            baseline_calls = culprit_model::format::digits(base.executions.to_string()),
            recent_calls = culprit_model::format::digits(recent.executions.to_string())
        )];
        let counts = |a: Option<u64>, b: Option<u64>| {
            a.zip(b).map(|(a, b)| {
                (culprit_model::format::digits(a.to_string()), culprit_model::format::digits(b.to_string()))
            })
        };
        if let Some((a, b)) = counts(base.disk_tables, recent.disk_tables) {
            details.push(culprit_model::t!("incident.mysql.digest.disk_tables", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.rows_examined, recent.rows_examined) {
            details.push(culprit_model::t!("incident.mysql.digest.rows_examined", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.sort_merge_passes, recent.sort_merge_passes) {
            details.push(culprit_model::t!("incident.mysql.digest.sort_merge_passes", before = a, after = b));
        }
        details
    }
}

impl MysqlDigestReading {
    fn matches_key(&self, key: &str) -> bool {
        self.reference.is_valid()
            && matches!(&self.reference.native_key,
            NativeRecordIdentity::Operational { source, key: row } if source == MYSQL_DIGEST_SOURCE && row == key)
            && [&self.executions, &self.elapsed_picoseconds]
                .into_iter()
                .chain(self.disk_tables.as_ref())
                .chain(self.rows_examined.as_ref())
                .chain(self.sort_merge_passes.as_ref())
                .all(|value| Counter::parse(value).is_ok())
    }
}

pub fn digest_birth(digest: &NativeQueryIdentity) -> Option<u64> {
    let birth = digest.qualifiers.get("first_seen_us")?;
    (matches!(digest.query_id.len(), 32 | 64)
        && digest.query_id.bytes().all(|b| b.is_ascii_hexdigit())
        && digest.qualifiers.len() == 2
        && digest.qualifiers.contains_key("schema")
        && Counter::parse(birth).is_ok_and(|value| value.get() > 0))
    .then(|| birth.parse().ok())
    .flatten()
}
