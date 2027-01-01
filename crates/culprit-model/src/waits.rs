use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{EngineId, i18n::ReportText, resources::Signal};

pub use crate::{SignalScope, WaitClass, WaitScope};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitStat<Category = Option<WaitClass>> {
    pub mechanism: Option<WaitMechanism>,
    /// A source's unclassified wait remains unknown, even when it has a measured duration.
    pub category: Category,
    pub wait_type: Option<String>,
    /// Cumulative recorded waiting. A task count alone supplies no measured duration.
    pub wait_ms: Option<f64>,
    pub tasks: Option<f64>,
}

/// A native row retains the exact category spelling alongside the analytical class.
pub type NamedWait = WaitStat<String>;

impl<Category> WaitStat<Category> {
    pub fn measured_wait_ms(&self) -> Option<f64> {
        self.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0)
    }

    pub fn compare_duration(&self, other: &Self) -> std::cmp::Ordering {
        compare_wait_duration(self.measured_wait_ms(), other.measured_wait_ms())
    }

    fn map_category<T>(self, project: impl FnOnce(Category) -> T) -> WaitStat<T> {
        WaitStat {
            mechanism: self.mechanism,
            category: project(self.category),
            wait_type: self.wait_type,
            wait_ms: self.wait_ms,
            tasks: self.tasks,
        }
    }
}

impl NamedWait {
    /// Keep a spelling only when the portable class cannot reproduce it.
    pub fn split(rows: impl IntoIterator<Item = Self>) -> (Vec<WaitStat>, std::collections::BTreeMap<usize, String>) {
        let mut labels = std::collections::BTreeMap::new();
        let portable = rows
            .into_iter()
            .enumerate()
            .map(|(slot, row)| {
                row.map_category(|label| {
                    let class = WaitClass::from_label(&label);
                    if class.is_none_or(|class| class.category() != label) {
                        labels.insert(slot, label);
                    }
                    class
                })
            })
            .collect();
        (portable, labels)
    }
}

impl WaitStat {
    /// A native label may restore spelling, but cannot supply a different measurement class.
    pub fn labels_match(rows: &[Self], labels: &std::collections::BTreeMap<usize, String>) -> bool {
        labels
            .iter()
            .all(|(slot, label)| rows.get(*slot).is_some_and(|row| row.category == WaitClass::from_label(label)))
    }

    pub fn with_recorded_label(self, label: Option<String>) -> NamedWait {
        self.map_category(|category| {
            label.unwrap_or_else(|| category.map_or_else(String::new, |class| class.category().to_owned()))
        })
    }
}

impl From<WaitStat> for NamedWait {
    fn from(row: WaitStat) -> Self {
        row.with_recorded_label(None)
    }
}

impl RecordedWait for NamedWait {
    fn class(&self) -> Option<WaitClass> {
        WaitClass::from_label(&self.category)
    }
    fn duration_ms(&self) -> Option<f64> {
        self.measured_wait_ms()
    }
}

/// A source-native reason for log-rate governance. These historical waits do not identify a current component,
/// its pending bytes, a particular request, or the cause of an application's current delay.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum LogRateGovernanceReason {
    PageServerLogApply,
    ReplicaLogApply,
    LogServiceDestage,
    LogStorageDestage,
    GeoReplicaLogApply,
    PageServerCheckpoint,
    MigrationTargetLogApply,
}
impl LogRateGovernanceReason {
    pub const ALL: &[Self] = &[
        Self::PageServerLogApply,
        Self::ReplicaLogApply,
        Self::LogServiceDestage,
        Self::LogStorageDestage,
        Self::GeoReplicaLogApply,
        Self::PageServerCheckpoint,
        Self::MigrationTargetLogApply,
    ];

    pub fn label(self) -> String {
        match self {
            Self::PageServerLogApply => crate::t!("core.waits.log_governance.page_server_apply"),
            Self::ReplicaLogApply => crate::t!("core.waits.log_governance.replica_apply"),
            Self::LogServiceDestage => crate::t!("core.waits.log_governance.log_service_destage"),
            Self::LogStorageDestage => crate::t!("core.waits.log_governance.log_storage_destage"),
            Self::GeoReplicaLogApply => crate::t!("core.waits.log_governance.geo_replica_apply"),
            Self::PageServerCheckpoint => crate::t!("core.waits.log_governance.page_server_checkpoint"),
            Self::MigrationTargetLogApply => crate::t!("core.waits.log_governance.migration_target_apply"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", content = "reason", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WaitMechanism {
    LogRateGovernance(LogRateGovernanceReason),
    /// A native wait for result transfer to the client. It does not identify a client or transport fault.
    ClientResultOutput,
}
impl WaitMechanism {
    pub fn class(self) -> WaitClass {
        match self {
            Self::LogRateGovernance(_) => WaitClass::LogGovernance,
            Self::ClientResultOutput => WaitClass::Network,
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::LogRateGovernance(reason) => reason.label(),
            Self::ClientResultOutput => crate::t!("core.waits.client_result_output"),
        }
    }
}

/// Qualification of query wait classes, independent of their positive observed totals. A source can measure only
/// some classes; an enabled, completely read I/O source does not establish zero lock waiting.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryWaitCoverage {
    pub classes: Vec<WaitClass>,
    pub complete: bool,
}
impl QueryWaitCoverage {
    pub fn is_valid(&self) -> bool {
        self.classes.iter().collect::<std::collections::BTreeSet<_>>().len() == self.classes.len()
    }
    pub fn measures(&self, class: WaitClass) -> bool {
        self.complete && self.is_valid() && self.classes.contains(&class)
    }
}

/// One query's part in a wait category.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitQuery {
    pub id: String,
    /// The statement on one line, shortened.
    pub text: String,
    /// Accumulated recorded category time; parallel worker timers can exceed query elapsed time.
    pub wait_ms: f64,
    /// Recorded category time divided by executions, not an elapsed run duration or a maximum.
    /// Absent when the execution count is unknown, nonpositive or cannot produce a finite average.
    pub mean_recorded_ms: Option<f64>,
    pub executions: f64,
    pub rows_per_run: Option<f64>,
}

/// An independently typed native mechanism subtotal. The containing report owns its original measurement period;
/// a historical counter does not identify a current named component or a current application incident.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitMechanismSummary {
    pub mechanism: WaitMechanism,
    pub label: String,
    pub native_types: Vec<String>,
    pub wait_ms: f64,
}

/// One category of waiting, explained in plain words.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitCategory {
    pub mechanisms: Vec<WaitMechanismSummary>,
    /// Stable analytical class, serialized as its kebab-case key.
    pub key: WaitClass,
    /// What a person calls it, e.g. "Sending results".
    pub label: String,
    pub wait_ms: f64,
    pub share: f64,
    /// The engine's own name for the biggest part, e.g. ASYNC_NETWORK_IO, ClientWrite.
    pub top_wait: Option<String>,
    /// What this kind of waiting means, in one or two sentences.
    pub meaning: String,
    /// What the numbers say about this database, e.g. "3 of these queries return 50K+ rows per call".
    pub detail: Option<String>,
    /// The queries behind it, biggest first. Empty when the engine doesn't attribute this category to statements.
    pub queries: Vec<WaitQuery>,
    /// Why `queries` is empty, when it is.
    pub attribution: Option<String>,
}

/// Recorded waits or sampled activity, with the source's own period. Activity observations have no measured
/// millisecond total; their weights must not be interpreted as query elapsed time or CPU utilization.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitsReport {
    pub engine: EngineId,
    pub scope: WaitScope,
    // Where the numbers come from and how far back they reach, e.g. "Query Store, last 7 days".
    pub source: String,
    pub total_ms: Option<f64>,
    pub categories: Vec<WaitCategory>,
    // What the engine can't tell, and what would unlock more.
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity: Option<ActivityReport>,
}

/// Metadata for independently retained activity samples. First/last observations do not prove continuous coverage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityPeriod {
    pub source: crate::LocalizedText,
    pub requested_start: String,
    pub requested_end: String,
    pub first_sample: Option<String>,
    pub last_sample: Option<String>,
    pub scope: crate::workload::CounterScope,
    pub nodes: Vec<String>,
    pub observations: f64,
    pub weighted_observations: f64,
    pub partial: bool,
    pub notes: Vec<crate::LocalizedText>,
}

/// Aggregated native task observations, kept apart from measured wait durations and statement lifetime totals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityHistory {
    pub period: ActivityPeriod,
    pub events: Vec<ActivityEvent>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityEvent {
    pub category: String,
    pub component: String,
    pub wait_event: String,
    pub query_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node: Option<String>,
    pub observations: f64,
    pub weighted_observations: f64,
}

/// Sample shares, never shares of a statement's elapsed time. Queries may span several concurrent native components.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityReport {
    pub period: ActivityPeriod,
    pub categories: Vec<ActivityCategory>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityCategory {
    pub key: WaitClass,
    pub label: String,
    pub observations: f64,
    pub weighted_observations: f64,
    pub share: f64,
    pub events: Vec<ActivityEvent>,
    pub queries: Vec<ActivityQuery>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityQuery {
    pub id: String,
    pub text: Option<String>,
    pub observations: f64,
    pub weighted_observations: f64,
    pub share_of_category: f64,
}

/// A short "right now" sample: the difference between two readings, or sessions sampled every second.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitSample<W = WaitStat> {
    pub engine: EngineId,
    pub taken_at: String,
    pub seconds: f64,
    /// How it was measured, e.g. "difference of two readings of sys.dm_os_wait_stats 30 s apart".
    pub method: ReportText,
    pub total_ms: f64,
    /// Category, top wait, time waited during the sample, and (when sampled) how many observations.
    pub categories: Vec<W>,
    /// Rates over the sample (batches/s, compiles/s, commits/s…).
    pub signals: Vec<Signal>,
    /// Sessions doing work on average during the sample, when the engine samples sessions.
    pub active_sessions: Option<f64>,
    pub notes: Vec<ReportText>,
}

/// One class of waiting in a live sample, under the same key and label as in a scan's waits. A class seen only in rows
/// without a duration has no time and no share.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitSampleCategory {
    pub key: WaitClass,
    pub label: String,
    pub wait_ms: Option<f64>,
    /// Share of the sample's measured waiting.
    pub share: Option<f64>,
    /// The engine's own name for the longest wait in the class.
    pub top_wait: Option<String>,
}

impl<W> WaitSample<W> {
    pub fn map_categories<T>(self, convert: impl FnMut(W) -> T) -> WaitSample<T> {
        self.with_categories(|rows| rows.into_iter().map(convert).collect())
    }

    pub fn with_categories<T>(self, convert: impl FnOnce(Vec<W>) -> Vec<T>) -> WaitSample<T> {
        WaitSample {
            engine: self.engine,
            taken_at: self.taken_at,
            seconds: self.seconds,
            method: self.method,
            total_ms: self.total_ms,
            categories: convert(self.categories),
            signals: self.signals,
            active_sessions: self.active_sessions,
            notes: self.notes,
        }
    }
}

impl WaitSample {
    /// A live chart keeps unclassified time in the catch-all display group.
    pub fn for_display(self) -> WaitSample<NamedWait> {
        self.map_categories(|row| row.map_category(|class| class.unwrap_or(WaitClass::Other).category().to_owned()))
    }
}

/// Only a sum that still represents both positive observations can establish a measured wait.
/// A rounded-away fragment leaves the larger observation as an independently supported lower bound.
#[derive(Debug, PartialEq)]
pub enum WaitSum {
    Measured(f64),
    LowerBound(f64),
    Unavailable,
}

impl WaitSum {
    pub fn combine(left: f64, right: f64) -> Self {
        Self::from_converted_total(left, right, left + right)
    }

    /// The native owner may have added integers exactly before converting their sum to milliseconds.
    /// Check the published total against both independently converted observations.
    pub fn from_converted_total(left: f64, right: f64, total: f64) -> Self {
        if [left, right, total].into_iter().any(|value| !value.is_finite() || value < 0.0) {
            return Self::Unavailable;
        }
        let larger = left.max(right);
        let smaller = left.min(right);
        // Subtracting the larger operand recovers the increment. Whole observations must still
        // contribute their exact integer value, while fractional timers can have binary roundoff.
        let increment = total - larger;
        let rounded_integer = larger.fract() == 0.0 && smaller.fract() == 0.0 && increment != smaller;
        if (smaller > 0.0 && increment <= 0.0) || rounded_integer {
            Self::LowerBound(larger)
        } else {
            Self::Measured(total)
        }
    }

    pub fn measured(self) -> Option<f64> {
        match self {
            Self::Measured(total) => Some(total),
            Self::LowerBound(_) | Self::Unavailable => None,
        }
    }
}

pub fn compare_wait_duration(left: Option<f64>, right: Option<f64>) -> std::cmp::Ordering {
    match (left, right) {
        (Some(left), Some(right)) => left.total_cmp(&right),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

pub trait RecordedWait {
    fn class(&self) -> Option<WaitClass>;
    fn duration_ms(&self) -> Option<f64>;
}

impl RecordedWait for WaitStat {
    fn class(&self) -> Option<WaitClass> {
        self.category
    }

    fn duration_ms(&self) -> Option<f64> {
        self.wait_ms
    }
}

impl<P, C, V, W: RecordedWait> crate::workload::QueryStat<P, C, V, W> {
    fn waits_for(&self, class: WaitClass) -> impl Iterator<Item = &W> {
        self.waits.iter().filter(move |wait| wait.class() == Some(class))
    }
    fn native_lock_timer(&self, class: WaitClass) -> Option<f64> {
        (class == WaitClass::Lock).then(|| self.spread.as_ref().and_then(|spread| spread.lock_ms)).flatten()
    }
    /// Known positive/zero rows can be inspected even when the source is partial. This is an observed subtotal,
    /// never proof that an absent class was zero.
    pub fn observed_wait_ms(&self, class: WaitClass) -> Option<f64> {
        let mut waits = self.waits_for(class);
        let Some(first) = waits.next() else {
            return self.native_lock_timer(class).filter(|ms| ms.is_finite() && *ms >= 0.0);
        };
        let first = add_wait_ms(0.0, first)?;
        waits.try_fold(first, add_wait_ms)
    }
    /// A complete, qualified class can establish zero. A native timer may measure only a subset of that class.
    /// Invalid or partial observations
    /// cannot be interpreted as a zero, including when their displayed vector contains other wait classes.
    pub fn measured_wait_ms(&self, class: WaitClass) -> Option<f64> {
        if !self.waits_coverage.as_ref()?.measures(class) {
            return None;
        }
        if self.waits_for(class).next().is_none() && self.native_lock_timer(class).is_none() {
            Some(0.0)
        } else {
            self.observed_wait_ms(class)
        }
    }

    /// Withdrawing invalid measurements must also withdraw their qualification; otherwise an erased value could
    /// become a fabricated measured zero on the next read.
    pub fn invalidate_wait_class(&mut self, class: WaitClass) {
        self.waits.retain(|wait| wait.class() != Some(class));
        if let Some(coverage) = &mut self.waits_coverage {
            coverage.classes.retain(|covered| *covered != class);
        }
        if class == WaitClass::Lock
            && let Some(spread) = &mut self.spread
        {
            spread.lock_ms = None;
        }
    }
}

fn add_wait_ms(total: f64, wait: &impl RecordedWait) -> Option<f64> {
    WaitSum::combine(total, wait.duration_ms()?).measured()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_wait_sums_preserve_zero_and_reject_loss_in_both_orders() {
        let large = 2.0_f64.powi(54);
        for (left, right) in [(1.0, large), (large, 1.0)] {
            let sum = WaitSum::combine(left, right);
            assert_eq!(sum, WaitSum::LowerBound(large));
            assert_eq!(sum.measured(), None);
        }
        assert_eq!(WaitSum::combine(0.0, large).measured(), Some(large));
        assert_eq!(WaitSum::combine(large, 0.0).measured(), Some(large));
        assert_eq!(WaitSum::combine(0.0, 0.0).measured(), Some(0.0));
        assert_eq!(WaitSum::combine(0.5, 1.25).measured(), Some(1.75));
        assert_eq!(WaitSum::combine(f64::MAX, f64::MAX), WaitSum::Unavailable);
        for invalid in [f64::INFINITY, f64::NAN, -1.0] {
            assert_eq!(WaitSum::combine(invalid, 2.0), WaitSum::Unavailable);
            assert_eq!(WaitSum::combine(2.0, invalid), WaitSum::Unavailable);
        }
    }

    #[test]
    fn wait_sums_reject_partly_rounded_integers_but_accept_fractional_measurements() {
        let large = (crate::native_counters::MAX_EXACT_COUNT - 1) as f64;
        for (left, right) in [(2.0, large), (large, 2.0)] {
            assert_eq!(WaitSum::combine(left, right), WaitSum::LowerBound(large));
        }
        assert_eq!(WaitSum::combine(large, 1.0).measured(), Some(large + 1.0));
        assert_eq!(WaitSum::combine(0.1, 0.2).measured(), Some(0.1 + 0.2));
    }

    #[test]
    fn unknown_and_measured_zero_have_distinct_wire_values() {
        let mut wait = WaitStat {
            mechanism: None,
            category: None,
            wait_type: Some("reported event".into()),
            wait_ms: None,
            tasks: Some(3.0),
        };
        let unknown = serde_json::to_value(&wait).unwrap();
        assert!(unknown.get("wait_ms").unwrap().is_null());
        assert!(unknown.get("category").unwrap().is_null());
        assert_eq!(serde_json::from_value::<WaitStat>(unknown).unwrap(), wait);

        wait.category = Some(WaitClass::Io);
        wait.wait_ms = Some(0.0);
        let zero = serde_json::to_value(&wait).unwrap();
        assert_eq!(zero["wait_ms"].as_f64(), Some(0.0));
        assert_eq!(zero["category"].as_str(), Some("io"));
        assert_eq!(serde_json::from_value::<WaitStat>(zero).unwrap(), wait);
    }

    #[test]
    fn wait_class_classifies_native_labels_and_serializes_kebab_case() {
        assert_eq!(WaitClass::from_label("Network"), Some(WaitClass::Network));
        assert_eq!(WaitClass::from_label("Tran Log IO"), Some(WaitClass::Log));
        assert_eq!(WaitClass::from_label("Log Rate Governor"), Some(WaitClass::LogGovernance));
        assert_eq!(WaitClass::from_label("LWLock"), Some(WaitClass::Latch));
        assert_eq!(WaitClass::from_label("Buffer"), Some(WaitClass::Latch));
        assert_eq!(WaitClass::from_label("Table IO"), Some(WaitClass::Rows));
        assert_eq!(WaitClass::from_label("Idle"), None);
        assert_eq!(WaitClass::classify("Idle"), WaitClass::Other);

        let category = WaitCategory {
            mechanisms: vec![],
            key: WaitClass::LogGovernance,
            label: "Log governance".into(),
            wait_ms: 10.0,
            share: 1.0,
            top_wait: None,
            meaning: String::new(),
            detail: None,
            queries: vec![],
            attribution: None,
        };
        let encoded = serde_json::to_value(&category).unwrap();
        assert_eq!(encoded["key"].as_str(), Some("log-governance"));
        assert_eq!(serde_json::from_value::<WaitCategory>(encoded).unwrap(), category);
    }
}
