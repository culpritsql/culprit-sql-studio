//! Compare work per execution within one native digest lifetime across two adjacent windows.
use super::*;
mod frame;
pub use frame::MysqlDigestFrame;

pub const MYSQL_DIGEST_SOURCE: &str = "performance_schema.events_statements_summary_by_digest";
pub(in crate::telemetry) const MYSQL_DIGEST_CAPTURE: &str =
    "mysql-performance_schema.events_statements_summary_by_digest";

pub(in crate::telemetry::counter_history) fn is_capture(source: &CollectionDescription) -> bool {
    source.target.engine() == crate::engine_ids::MYSQL
        && source.target.database().is_some()
        && source.source == MYSQL_DIGEST_CAPTURE
        && matches!(
            &source.observation,
            SourceObservation::Snapshot {
                header: None | Some(SnapshotCaptureHeader::Acquisition { .. }),
                scope: None,
                ..
            }
        )
        && source
            .observation
            .snapshot()
            .is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::StatementCounters && snapshot.is_valid())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
            && clocks.duration_at_most(std::time::Duration::from_secs(60 * MAX_REPLICATION_COMPARISON_MINUTES as u64))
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
        crate::format::duration(self.elapsed_ps as f64 / self.executions as f64 / 1e9)
    }
}

impl MysqlDigestRegression {
    fn windows(&self) -> Option<(DigestWork, DigestWork)> {
        let birth = digest_birth(&self.digest)?;
        let key = self.digest.statement_counter_key().ok()?;
        let first = identity::parse_utc_instant(&self.start.observed_at).ok()?;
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
            crate::t!(
                "incident.mysql.digest.regression.disk",
                digest = &self.digest.query_id,
                before = before,
                after = after
            )
        } else {
            crate::t!(
                "incident.mysql.digest.regression",
                digest = &self.digest.query_id,
                before = before,
                after = after
            )
        }
    }

    pub fn recorded_details(&self) -> Vec<String> {
        let Some((base, recent)) = self.windows() else { return vec![] };
        let mut details = vec![crate::t!(
            "incident.mysql.digest.windows",
            from = &self.start.observed_at,
            middle = &self.middle.observed_at,
            until = &self.end.observed_at,
            baseline_calls = crate::format::digits(base.executions.to_string()),
            recent_calls = crate::format::digits(recent.executions.to_string())
        )];
        let counts = |a: Option<u64>, b: Option<u64>| {
            a.zip(b).map(|(a, b)| (crate::format::digits(a.to_string()), crate::format::digits(b.to_string())))
        };
        if let Some((a, b)) = counts(base.disk_tables, recent.disk_tables) {
            details.push(crate::t!("incident.mysql.digest.disk_tables", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.rows_examined, recent.rows_examined) {
            details.push(crate::t!("incident.mysql.digest.rows_examined", before = a, after = b));
        }
        if let Some((a, b)) = counts(base.sort_merge_passes, recent.sort_merge_passes) {
            details.push(crate::t!("incident.mysql.digest.sort_merge_passes", before = a, after = b));
        }
        details
    }
    pub(in crate::telemetry::counter_history) fn matches_after(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        frame::read(source, &DiagnosticOriginalRow { reference: &self.end.reference, record })
            .is_some_and(|(digest, point)| digest == &self.digest && point == self.end)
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
                .all(|value| exact_counter(value))
    }
}

fn digest_birth(digest: &NativeQueryIdentity) -> Option<u64> {
    let birth = digest.qualifiers.get("first_seen_us")?;
    (matches!(digest.query_id.len(), 32 | 64)
        && digest.query_id.bytes().all(|b| b.is_ascii_hexdigit())
        && digest.qualifiers.len() == 2
        && digest.qualifiers.contains_key("schema")
        && positive_id(birth))
    .then(|| birth.parse().ok())
    .flatten()
}
