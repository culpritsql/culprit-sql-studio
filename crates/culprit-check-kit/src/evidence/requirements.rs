//! Declarative requirements for a negative check result. Partial evidence can still produce findings;
//! it cannot establish that an unobserved problem is absent. Requirements live beside each check.

use std::collections::BTreeSet;

use culprit_model::catalog::{IndexStat, IndexUsageScope, TableStat};
use culprit_model::check_evidence::{CheckEvidence, PLAN_VARIANT_MIN_RUNS};
use culprit_model::coverage::{same_source, source_gap, source_outcome, sources};
use culprit_model::engine_access::EngineAccess;
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::{DeadlockReport, PortablePlan};
use culprit_model::posture::{AUDIT_TRAIL_SOURCE, POSTURE_SOURCE, PostureSnapshot};
use culprit_model::resources::{Pressure, Signal, SignalStatus, StorageIdentities, signal_id};
use culprit_model::time::RATE_MIN_HOURS;
use culprit_model::waits::{RecordedWait, SignalScope, WaitClass, WaitStat};
use culprit_model::workload::{
    PER_DAY_MIN_HOURS, PlanVariant, QueryCosts, QueryStat, QueryTrend, Spread, StatementTemporaryWork, Timeline,
    TimelineSource, Workload, share::WorkMeasure,
};
use culprit_model::{
    EngineOwners, FindingId, LocalizedText, MeasurementScope, Profile, ServerInfo, SharedResourceIdentity,
    SnapshotBase, Source, SourceOutcome, SourceState, format, message,
};

use crate::{
    ListedCheck, PlansOfDay, SharedCheck,
    own_gaps::EngineEvidence,
    storage::{StorageCoverage, storage_subject, timing_coverage},
    workload_family::PLAN_CACHE_SUBJECT,
};

/// Which settings can't be judged without a source, named by their findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeededBy {
    Every,
    Only(&'static [&'static str]),
    /// The source is one of the reads that the list of settings is put together from. Without it the list is
    /// incomplete, but only its own settings stay open.
    Group(&'static [&'static str]),
}

/// How a server shows that each request got what it needs to run: a worker, or a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomForRequests {
    /// One signal counts the requests of the database that wait for a worker now. The other is the time that requests
    /// have waited since the server started.
    Queue { waiting: &'static str, waited: &'static str },
    /// It keeps how many connections were open at once.
    MostConnections,
    /// It says how many connections are open now, and nothing about the time before. `source` counts them.
    ConnectionsNow { source: &'static str },
}

/// What an engine declares about its own evidence for the portable rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvidencePolicy {
    /// Every source of this engine. A scan has to say what became of each one that a rule asks for.
    pub declared: &'static [Source],
    /// Engine-specific sources that settings are judged by, each with the settings that need it.
    pub settings_sources: &'static [(&'static str, NeededBy)],
    /// Sources that qualify the operational counter population on this engine.
    pub operational_sources: &'static [&'static str],
    /// `None` where no check asks for it.
    pub room_for_requests: Option<RoomForRequests>,
    /// Set where each node counts the reads of an index for itself: the read of a scan that asks all of them. Only it says
    /// since when all of them have counted.
    pub per_node_index_usage_source: Option<&'static str>,
    /// Statements count the runs a client cancelled apart from the ones that failed. Either count can then be missing
    /// alone, and the other doesn't say that every run finished.
    pub counts_cancelled_runs: bool,
    /// What this engine answers from sources of its own, each with its source. Without an answer the source says why.
    pub own_answers: &'static [(OwnAnswer, &'static str)],
}

/// A question of a shared check that an engine can answer from a source of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum OwnAnswer {
    /// The plan cache's totals, on an engine that also judges those for `QueryMeasure::FamiliesOrPlanCache`.
    PlanCache,
    /// A question about security and upkeep that a saved read of this engine was made for.
    Posture(PostureMeasure),
}

impl EvidencePolicy {
    fn source_of(&self, question: OwnAnswer) -> Option<&'static str> {
        self.own_answers.iter().find(|(answered, _)| *answered == question).map(|(_, source)| *source)
    }
}

/// Facts a source can contribute, independent of any check's identifier.
#[derive(Clone, Copy, Debug)]
pub enum Observation {
    RequestCounts,
    Spaces,
    Sequences,
    OperationalCounters,
    SyncStatsWaits,
}

#[derive(Clone, Copy, Debug)]
pub enum QueryMeasure {
    Work,
    /// How much of each of these kinds of work the main statements did, and how much all of them did together.
    Shares(&'static [WorkMeasure]),
    /// How often a statement runs and how many rows each run handles.
    RoundTrips,
    /// Families of statements, or a cache full of plans that ran once. Each is read by itself and shown without the other.
    FamiliesOrPlanCache,
    Plans,
    /// A plan, and how many rows every filter it runs without an index reads and keeps.
    FilteredScans,
    CapturedPlans,
    Timeline,
    PlanVariants,
    Variance,
    ParameterSpread,
    Failures,
    Planning,
    Jit,
    /// The log a statement writes, its share of all of it, the rows it was for, and the period they were counted over.
    LogBytes,
    Rows,
    /// Which columns have a histogram, and a plan that says on which conditions the server had to guess.
    Histograms,
    TemporaryWork,
    ParallelWorkers,
    InternalRetries,
    Waits(WaitClass),
    /// How long the statements of a day waited for each other, hour by hour.
    ContendedTime,
    /// How much run time the last days had, and the same days of the weeks before.
    GrowingWork,
}

#[derive(Clone, Copy, Debug)]
pub enum TableMeasure {
    Heap,
    /// A table can turn its own cleaning off, which only its storage options say. Dead rows are counted without them, so
    /// the check still runs, but finding nothing proves nothing.
    DeadRows,
    Xid,
    Bloat,
    HotUpdates,
    RowSize,
    /// Rows read in full scans, over a period long enough to give a daily rate.
    Scans,
    Writes,
    /// Rows changed since the table's statistics were updated.
    Changes,
    /// How many rows a table has, by its counters or the planner, and where its last partition ends.
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostureMeasure {
    PublicEndpoint,
    TransportEncryption,
    PasswordAuth,
    Auditing,
    BackupRetention,
    IntegrityCheck,
}

/// A reusable evidence contract. Custom checks can use the same evaluator in `Check::evidence_in`.
#[derive(Clone, Copy, Debug)]
pub enum Requirement<'a> {
    Observed(Observation, &'a [&'a str]),
    /// Questions that the check answers one by one. What one of them lacks leaves the others judged.
    Separate(&'a [Requirement<'a>]),
    /// The composition binds a presence predicate to a native record. The declaration owns its sources.
    Additional(&'a [&'a str]),
    Source(&'a str),
    IndexCatalog,
    /// The foreign keys, and the size of every table one of them leaves without an index.
    ForeignKeys,
    /// A week of counted reads for every index.
    IndexHistory,
    /// A week without reads for every index that nobody read so far.
    UnreadIndexes,
    /// The size of every index that nobody read so far. A small one isn't reported.
    UnreadIndexSizes,
    /// How much time a day the statements take, if a table is read in full so often that only this can say whether it
    /// matters.
    TimeOfFullReads,
    Query(QueryMeasure),
    Tables(TableMeasure),
    Posture(PostureMeasure),
    Statistics,
    /// A unique, current count for this database can establish an empty queue before display grading.
    CurrentDatabaseQueue(&'a str),
    /// Numbers of a whole server, for a check whose finding is about the server. Each has to be measured, and at least
    /// one has to cover an hour: how many connections are open now says nothing about the time before.
    WholeServer(&'a [&'a str]),
    /// Whether each request got a worker or a connection, as far as this engine shows it.
    RoomForRequests,
    Pressure {
        signal: Option<&'a str>,
        timed_files: bool,
        complete: bool,
    },
    /// The copies of this database. Their rows never prove that every copy was seen, so a scan without a finding doesn't
    /// say that all of them are fine.
    Replicas,
    /// How long each limit was reached. A scan that only has samples of the last hour can't prove that none was.
    TimeAtLimits,
    /// In how many hours sessions waited for the same thing. A check asks for these hours too, so it runs only where the
    /// host has counted them.
    RepeatedWaits,
    /// How long each statement was active in the last hour that is over, and in those before. It's the same with these.
    SampledHours,
    Settings,
    /// Settings that all come from this group of the list, where the engine reads the list in groups.
    SettingsGroup(&'a str),
    /// Native configuration cases may need a separately qualified same-read server role.
    ConfigurationApplicability,
    Deadlocks,
    Unknown,
    /// Evidence the check knows is incomplete, and why: the key of the message that says so.
    Incomplete(&'a str),
}

/// The same measured observation interval supports admission, diagnosis and verification.
pub trait EvidencePlanVariant {
    fn measured_span(&self) -> Option<(f64, f64)>;

    /// Whether anybody read if this plan is forced: a forced plan replaced nothing by itself.
    fn forcing_is_known(&self) -> bool;

    fn runs(&self) -> PlanRuns<'_>;
}

/// What the workload counted for one plan of a statement.
#[derive(Clone, Copy, Debug)]
pub struct PlanRuns<'a> {
    pub id: &'a str,
    pub executions: f64,
    pub mean_time_ms: f64,
    pub total_time_ms: f64,
}

impl<R> EvidencePlanVariant for PlanVariant<R> {
    fn measured_span(&self) -> Option<(f64, f64)> {
        if !self.executions.is_finite()
            || self.executions < PLAN_VARIANT_MIN_RUNS
            || !self.mean_time_ms.is_finite()
            || self.mean_time_ms < 0.0
        {
            return None;
        }
        let first = format::epoch_seconds(self.first_seen.as_deref()?)?;
        let last = format::epoch_seconds(self.last_seen.as_deref()?)?;
        (first <= last).then_some((first, last))
    }

    fn forcing_is_known(&self) -> bool {
        self.is_forced.is_some()
    }

    fn runs(&self) -> PlanRuns<'_> {
        PlanRuns {
            id: &self.id,
            executions: self.executions,
            mean_time_ms: self.mean_time_ms,
            total_time_ms: self.total_time_ms,
        }
    }
}

/// How often a statement must have run before the spread of its times says something.
pub const MIN_RUNS_TO_COMPARE: f64 = 50.0;
const MIN_RUNS_OF_A_PLAN: f64 = 10.0;
const MIN_SHARE_OF_A_PLAN: f64 = 0.01;

/// The plans of a statement that ran often enough to compare their times. None when the statement itself ran too
/// rarely, or when its counters contradict each other.
pub fn comparable_plans<P, C, V: EvidencePlanVariant, W>(query: &QueryStat<P, C, V, W>) -> Vec<&V> {
    let counted = |value: f64| value.is_finite() && value >= 0.0;
    let plans = query.workload_plans();
    let mut ids = BTreeSet::new();
    let coherent = plans.iter().map(EvidencePlanVariant::runs).all(|plan| {
        !plan.id.is_empty()
            && ids.insert(plan.id)
            && [plan.executions, plan.mean_time_ms, plan.total_time_ms].into_iter().all(counted)
            && plan.executions <= query.executions
    });
    if !coherent || !counted(query.total_time_ms) || query.executions < MIN_RUNS_TO_COMPARE {
        return Vec::new();
    }
    let enough = MIN_RUNS_OF_A_PLAN.max(query.executions * MIN_SHARE_OF_A_PLAN);
    plans.iter().filter(|plan| plan.runs().executions >= enough).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlansKnown {
    Well,
    /// They ran often enough, but nobody could read whether one of them is forced.
    ButForcing,
    TooLittle,
}

fn plans_known(plans: &[impl EvidencePlanVariant]) -> PlansKnown {
    if plans.len() < 2 || plans.iter().any(|plan| plan.measured_span().is_none()) {
        PlansKnown::TooLittle
    } else if plans.iter().all(EvidencePlanVariant::forcing_is_known) {
        PlansKnown::Well
    } else {
        PlansKnown::ButForcing
    }
}

/// Of the day that the hour of this query belongs to, if its plans were kept.
fn plans_of_query<P, C, V: EvidencePlanVariant, W>(
    query: &QueryStat<P, C, V, W>,
    plans_of_day: Option<&PlansOfDay>,
) -> PlansKnown {
    let of_day = plans_of_day.and_then(|day| day.get(&query.id));
    of_day.map_or_else(|| plans_known(query.workload_plans()), |plans| plans_known(plans))
}

pub type EvidenceWorkload<S> = Workload<
    <S as ScanEvidenceSource>::Plan,
    <S as ScanEvidenceSource>::Costs,
    <S as ScanEvidenceSource>::Variant,
    <S as ScanEvidenceSource>::Wait,
>;

/// Narrow read contract for declarative evidence assessment (`assess_with` / `assess_in`),
/// implemented for `culprit_model::SnapshotBase` and Core's native snapshot composition.
pub trait ScanEvidenceSource {
    type Plan;
    type Costs: AsRef<QueryCosts>;
    type Variant: EvidencePlanVariant;
    type Wait: RecordedWait;

    fn sources(&self) -> &[SourceOutcome];
    fn server(&self) -> &ServerInfo;
    /// The database that the scan read, if the server could tell it from every other.
    fn identity(&self) -> Option<&DatabaseIdentity>;
    fn taken_at(&self) -> &str;
    fn workload(&self) -> Option<&EvidenceWorkload<Self>>;
    fn pressure(&self) -> Option<&Pressure>;
    fn deadlocks(&self) -> Option<&DeadlockReport>;
    fn has_foreign_keys(&self) -> bool;

    /// Whether every table with a foreign key that no index serves has a known size.
    /// Without interpreted indexes a source can only ask it of every table with a key.
    fn unindexed_foreign_keys_are_sized(&self) -> bool;
    fn has_settings(&self) -> bool;
    fn has_histograms(&self) -> bool;
    /// Whether the captured plan of the statement at `position` says on which conditions the server had to guess, see
    /// [`crate::guessed_filters`].
    fn guesses_are_known(&self, position: usize) -> bool;
    /// Whether the database's waits were read, each with its time.
    fn has_waits(&self) -> bool;
    fn indexes(&self) -> Vec<&IndexStat>;
    fn tables_empty(&self) -> bool;
    fn all_tables_measured(&self, measure: TableMeasure) -> bool;
    fn tables(&self) -> Vec<&TableStat>;

    /// Whose reads the index-usage counters hold. Plain `SnapshotBase` doesn't record it and therefore fails closed.
    fn index_usage_scope(&self) -> Option<IndexUsageScope> {
        None
    }

    /// Whether the captured plan of the statement at `position` measures every filter it runs without an index.
    /// Only a composition can read the tables and indexes a plan names, so plain `SnapshotBase` fails closed.
    fn filtered_scans_are_measured(&self, _position: usize, _engine: EngineAccess) -> bool {
        false
    }

    /// Native-only observations (`Spaces`, `Sequences`, `OperationalCounters`) absent from `SnapshotBase`.
    fn has_native_observation(&self, _observation: Observation) -> bool {
        false
    }

    /// Security posture snapshot, when present on a native composition.
    fn posture(&self) -> Option<&PostureSnapshot> {
        None
    }

    /// Whether a separate plan-cache observation is attached to a native composition.
    fn has_plan_cache(&self) -> bool {
        false
    }
}

/// Why this timeline can't show that a statement got slower.
pub fn timeline_problem(timeline: Option<&Timeline>) -> Option<Message> {
    let Some(timeline) = timeline.filter(|timeline| timeline.len() >= 4) else {
        return Some(message!("evidence.timeline_short"));
    };
    // A bucket of the slow query log averages the runs it kept, the slow ones: a wider tail (one lock episode) reads as
    // the statement getting slower while its typical run didn't change.
    matches!(timeline.source, TimelineSource::SlowLog | TimelineSource::TerminalQueryLog)
        .then(|| message!("evidence.timeline_of_kept_runs"))
}

/// Whether every bucket of `timeline` has a measured value in `trend`.
pub fn timeline_is_measured(timeline: Option<&Timeline>, trend: Option<&QueryTrend>) -> bool {
    timeline
        .zip(trend)
        .is_some_and(|(timeline, trend)| (0..timeline.len()).all(|i| timeline.statement_bucket(trend, i).is_some()))
}

/// Whether a statement has enough measured runs and spread counters for variance assessment.
pub fn variance_is_measured(stddev_time_ms: Option<f64>, max_time_ms: Option<f64>, executions: f64) -> bool {
    stddev_time_ms.is_some() && max_time_ms.is_some() && executions >= MIN_RUNS_TO_COMPARE
}

/// Whether a statement's runtime distribution spread carries enough bounded percentile samples.
pub fn parameter_spread_is_measured(spread: Option<&Spread>) -> bool {
    spread.and_then(|spread| spread.bounded_distributions()).is_some_and(|observed| {
        observed.iter().any(|distribution| {
            distribution.is_usable()
                && distribution.population.sample_count().is_some_and(|count| count as f64 >= MIN_RUNS_TO_COMPARE)
                && distribution.p50.as_ref().and_then(|quantile| quantile.upper_ms()).is_some()
                && distribution.p99.as_ref().and_then(|quantile| quantile.lower_ms()).is_some()
        })
    })
}

/// Narrow catalog facts for [`table_is_measured`], shared by portable and native table rows.
#[derive(Clone, Copy, Debug)]
pub struct TableMeasureFacts {
    pub rows: Option<f64>,
    pub planner_rows: Option<f64>,
    pub is_heap: Option<bool>,
    pub dead_rows: Option<f64>,
    pub xid_age: Option<f64>,
    pub updates: Option<f64>,
    pub bloat_bytes: Option<f64>,
    pub hot_updates: Option<f64>,
    pub lob_bytes: Option<f64>,
    /// Its rows without the large values kept apart, or all of its data.
    pub row_bytes: Option<f64>,
    pub seq_rows_read: Option<f64>,
    pub modifications_since_analyze: Option<f64>,
    pub has_storage: bool,
}

impl From<&TableStat> for TableMeasureFacts {
    fn from(table: &TableStat) -> Self {
        Self {
            rows: table.rows,
            planner_rows: table.storage.as_ref().and_then(|v| v.planner_rows),
            is_heap: table.is_heap,
            dead_rows: table.dead_rows,
            xid_age: table.xid_age,
            updates: table.updates,
            bloat_bytes: table.storage.as_ref().and_then(|v| v.bloat_bytes),
            hot_updates: table.storage.as_ref().and_then(|v| v.hot_updates),
            lob_bytes: table.lob_bytes,
            row_bytes: table.in_row_bytes.or(table.data_bytes),
            seq_rows_read: table.seq_rows_read,
            modifications_since_analyze: table.modifications_since_analyze,
            has_storage: table.storage.is_some(),
        }
    }
}

/// Whether one catalog table satisfies `measure`.
pub fn table_is_measured(
    table: TableMeasureFacts,
    measure: TableMeasure,
    has_measured_writes: impl FnOnce() -> bool,
) -> bool {
    match measure {
        TableMeasure::Heap => table.is_heap.is_some() && table.rows.is_some(),
        TableMeasure::DeadRows => table.rows.is_some() && table.dead_rows.is_some() && table.has_storage,
        TableMeasure::Xid => table.xid_age.is_some(),
        TableMeasure::Bloat => table.bloat_bytes.is_some(),
        TableMeasure::HotUpdates => table.updates.is_some() && table.hot_updates.is_some(),
        TableMeasure::RowSize => table.rows.is_some() && table.lob_bytes.is_some() && table.row_bytes.is_some(),
        TableMeasure::Scans => table.rows.is_some() && table.seq_rows_read.is_some(),
        TableMeasure::Writes => has_measured_writes(),
        TableMeasure::Changes => table.rows.is_some() && table.modifications_since_analyze.is_some(),
        TableMeasure::Capacity => table.rows.or(table.planner_rows).is_some(),
    }
}

fn gap<S: ScanEvidenceSource + ?Sized>(s: &S, policy: EvidencePolicy, names: &[&str]) -> Option<LocalizedText> {
    source_gap(s.sources(), names).or_else(|| unrecorded(s, policy, names))
}

/// Another engine's source isn't missing. One of this engine's may have been read or not.
fn unrecorded<S: ScanEvidenceSource + ?Sized>(s: &S, policy: EvidencePolicy, names: &[&str]) -> Option<LocalizedText> {
    let mut own = names.iter().filter(|name| policy.declared.iter().any(|source| same_source(source.name, name)));
    own.any(|name| source_outcome(s.sources(), name).is_none())
        .then(|| message!("evidence.source_outcome_missing").into())
}

/// Nothing was seen of a source that failed. What was found without a word about its source still stands.
fn unread<S: ScanEvidenceSource + ?Sized>(s: &S, policy: EvidencePolicy, names: &[&str]) -> Option<CheckEvidence> {
    let failed = source_gap(s.sources(), names).map(CheckEvidence::Unavailable);
    failed.or_else(|| unrecorded(s, policy, names).map(CheckEvidence::Insufficient))
}

/// What the read recorded, or our sentence for a read that didn't say why.
fn reason_of(outcome: &SourceOutcome, unexplained: impl FnOnce() -> Message) -> LocalizedText {
    outcome.reason.clone().unwrap_or_else(|| unexplained().into())
}

fn settings_are_incomplete<S: ScanEvidenceSource + ?Sized>(s: &S) -> bool {
    source_outcome(s.sources(), sources::SETTINGS).is_some_and(|list| list.state == SourceState::Partial)
}

/// Why this part of the settings wasn't read. A list that is whole needs no word about its parts.
fn group_gap<S: ScanEvidenceSource + ?Sized>(s: &S, group: &str) -> Option<LocalizedText> {
    settings_are_incomplete(s).then(|| source_gap(s.sources(), &[group])).flatten()
}

/// The list can be incomplete because of groups that the engine names. Those stay open by themselves.
fn settings_gap<S: ScanEvidenceSource + ?Sized>(s: &S, policy: EvidencePolicy) -> Option<LocalizedText> {
    let mut groups = policy.settings_sources.iter().filter(|(_, needed)| matches!(needed, NeededBy::Group(_)));
    let named = groups.any(|(group, _)| group_gap(s, group).is_some());
    gap(s, policy, &[sources::SETTINGS]).filter(|_| !named)
}

/// A source that only some settings need leaves the others judged.
fn settings_in_doubt<S: ScanEvidenceSource + ?Sized>(s: &S, policy: EvidencePolicy) -> CheckEvidence {
    let mut open = BTreeSet::new();
    let mut reason = None;
    for (source, needed) in policy.settings_sources {
        let (why, settings) = match needed {
            NeededBy::Every => continue,
            NeededBy::Only(settings) => (gap(s, policy, &[source]), settings),
            NeededBy::Group(settings) => (group_gap(s, source), settings),
        };
        if let Some(why) = why {
            open.extend(settings.iter());
            reason.get_or_insert(why);
        }
    }
    let open = open.into_iter().map(|setting| FindingId::new(&SharedCheck::Config.id(), setting));
    match (reason, open.collect()) {
        (None, _) => CheckEvidence::Available,
        (Some(reason), Ok(findings)) => CheckEvidence::AllBut { findings, reason },
        (Some(reason), Err(_)) => CheckEvidence::Insufficient(reason),
    }
}

fn storage_evidence<S: ScanEvidenceSource + ?Sized>(s: &S, pressure: &Pressure) -> CheckEvidence {
    let Some(outcome) = source_outcome(s.sources(), sources::FILE_LATENCY) else {
        return CheckEvidence::Insufficient(message!("evidence.source_outcome_missing").into());
    };
    let incomplete = || message!("evidence.storage_assessment_incomplete");
    match outcome.state {
        SourceState::Unavailable => return CheckEvidence::Unavailable(reason_of(outcome, incomplete)),
        SourceState::Partial => return CheckEvidence::Insufficient(reason_of(outcome, incomplete)),
        SourceState::NotApplicable => {
            let unexplained = || message!("evidence.source_not_applicable");
            return CheckEvidence::NotApplicable(reason_of(outcome, unexplained));
        }
        SourceState::Collected | SourceState::Empty => {}
    }
    match timing_coverage(pressure.measured_files(), outcome.state == SourceState::Empty) {
        StorageCoverage::Timed => CheckEvidence::Available,
        StorageCoverage::Untimed => CheckEvidence::Insufficient(message!("evidence.storage_untimed").into()),
        StorageCoverage::Incomplete { files, others_timed: true } => {
            // The files that were judged still show what is gone.
            let identities = StorageIdentities::new(&s.server().database);
            let open = files
                .into_iter()
                .map(|file| FindingId::new(&SharedCheck::SlowStorage.id(), &storage_subject(file, identities)?).ok());
            match open.collect::<Option<BTreeSet<_>>>() {
                Some(open) => {
                    CheckEvidence::AllBut { findings: open.into_iter().collect(), reason: incomplete().into() }
                }
                None => CheckEvidence::Insufficient(incomplete().into()),
            }
        }
        StorageCoverage::Incomplete { others_timed: false, .. } => CheckEvidence::Insufficient(incomplete().into()),
    }
}

pub fn index_catalog_with<S: ScanEvidenceSource + ?Sized>(
    s: &S,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
) -> Option<LocalizedText> {
    catalog_problem(catalog_of(s, engine, own, &|_, _| true))
}

pub fn index_catalog_for_table_with<S: ScanEvidenceSource + ?Sized>(
    s: &S,
    schema: &str,
    table: &str,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
) -> Option<LocalizedText> {
    catalog_problem(catalog_of(s, engine, own, &|index_schema, index_table| {
        index_schema.eq_ignore_ascii_case(schema) && index_table.eq_ignore_ascii_case(table)
    }))
}

/// This read says how the rows are spread over the nodes. Without it nobody can judge an index of such an engine.
fn reads_table_storage(policy: EvidencePolicy) -> bool {
    policy.declared.iter().any(|source| source.name == sources::TABLE_STORAGE)
}

const CATALOG_SOURCES: &[&str] =
    &[sources::TABLES, sources::INDEXES, sources::FOREIGN_KEYS, sources::COLUMNS, sources::CATALOG];

fn catalog_of<S: ScanEvidenceSource + ?Sized>(
    s: &S,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
    judged: &dyn Fn(&str, &str) -> bool,
) -> CheckEvidence {
    if let Some(reason) = own.index_catalog_problem(s, judged) {
        return CheckEvidence::Unavailable(reason);
    }
    if engine.profile().requires_sharding_for_index_catalog() && !reads_table_storage(own.policy) {
        return CheckEvidence::Unavailable(message!("evidence.incomplete_coverage").into());
    }
    unread(s, own.policy, CATALOG_SOURCES).unwrap_or(CheckEvidence::Available)
}

/// Why a claim about a missing index can't be made.
fn catalog_problem(evidence: CheckEvidence) -> Option<LocalizedText> {
    match evidence {
        CheckEvidence::Unavailable(reason) | CheckEvidence::Insufficient(reason) => Some(reason),
        _ => None,
    }
}

pub fn assess_in<S: ScanEvidenceSource + ?Sized>(
    requirements: &[Requirement<'_>],
    s: &S,
    engine: EngineAccess,
) -> CheckEvidence {
    assess_with(requirements, s, engine, &EngineEvidence::declared(EvidencePolicy::default()), Beside::default())
}

/// The check runs as soon as one question has evidence. The first gap says what it couldn't answer.
fn separate(questions: impl Iterator<Item = CheckEvidence>) -> CheckEvidence {
    let (mut gap, mut beside_the_point, mut runs) = (None, None, false);
    for evidence in questions {
        match evidence {
            CheckEvidence::NotApplicable(reason) => {
                beside_the_point.get_or_insert(reason);
            }
            CheckEvidence::Unavailable(reason) => {
                gap.get_or_insert(reason);
            }
            CheckEvidence::Available
            | CheckEvidence::OfWholeServer(_)
            | CheckEvidence::Queries { reason: None, .. } => runs = true,
            CheckEvidence::Insufficient(reason)
            | CheckEvidence::AllBut { reason, .. }
            | CheckEvidence::Queries { reason: Some(reason), .. } => {
                runs = true;
                gap.get_or_insert(reason);
            }
        }
    }
    match (gap, beside_the_point) {
        (Some(reason), _) if runs => CheckEvidence::Insufficient(reason),
        (Some(reason), _) => CheckEvidence::Unavailable(reason),
        (None, Some(reason)) if !runs => CheckEvidence::NotApplicable(reason),
        (None, _) => CheckEvidence::Available,
    }
}

/// What is known beside the scan itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct Beside<'a> {
    /// Whether the check's additional observation was made. `None` if the check declares none.
    pub observed: Option<bool>,
    pub plans_of_day: Option<&'a PlansOfDay>,
    /// The server that all of the evidence is about. `None` for one database.
    pub whole_server: Option<&'a SharedResourceIdentity>,
}

/// The registered owner supplies stable evidence rules. Each check independently reports
/// whether its additional observation was made for this scan. Absence of a verdict stays unknown.
pub fn assess_with<S: ScanEvidenceSource + ?Sized>(
    requirements: &[Requirement<'_>],
    s: &S,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
    beside: Beside<'_>,
) -> CheckEvidence {
    if requirements.is_empty() {
        return CheckEvidence::Insufficient(message!("evidence.undeclared").into());
    }
    let mut result = CheckEvidence::Available;
    let mut of_whole_server = None;
    for requirement in requirements {
        match requirement.assess(s, engine, own, beside) {
            CheckEvidence::OfWholeServer(text) => of_whole_server = Some(text),
            evidence @ CheckEvidence::Unavailable(_) => return evidence,
            evidence @ CheckEvidence::NotApplicable(_) => result = evidence,
            evidence @ CheckEvidence::Insufficient(_)
                if matches!(
                    result,
                    CheckEvidence::Available | CheckEvidence::Queries { .. } | CheckEvidence::AllBut { .. }
                ) =>
            {
                result = evidence
            }
            CheckEvidence::AllBut { findings, reason } => match &mut result {
                CheckEvidence::Available => result = CheckEvidence::AllBut { findings, reason },
                // Each gap names the findings that it leaves open. All others were judged in full.
                CheckEvidence::AllBut { findings: open, reason: known } => {
                    open.extend(findings);
                    open.sort();
                    open.dedup();
                    if !known.text().contains(reason.text()) {
                        known.set(Message::append_paragraph(known.message(), reason.message()));
                    }
                }
                // Two gaps of different kinds leave everything open.
                CheckEvidence::Queries { .. } => result = CheckEvidence::Insufficient(reason),
                _ => {}
            },
            CheckEvidence::Queries { assessed, reason } => match &mut result {
                CheckEvidence::Available => result = CheckEvidence::Queries { assessed, reason },
                CheckEvidence::Queries { assessed: previous, reason: previous_reason } => {
                    previous.retain(|q| assessed.contains(q));
                    if previous_reason.is_none() {
                        *previous_reason = reason;
                    }
                }
                CheckEvidence::AllBut { reason, .. } => result = CheckEvidence::Insufficient(reason.clone()),
                _ => {}
            },
            _ => {}
        }
    }
    match (result, of_whole_server) {
        (CheckEvidence::Available, Some(text)) => CheckEvidence::OfWholeServer(text),
        (result, _) => result,
    }
}

fn has_observation<S: ScanEvidenceSource + ?Sized>(s: &S, observation: Observation) -> bool {
    match observation {
        Observation::RequestCounts => s.workload().is_some_and(|w| w.queries.iter().any(|q| q.requests.is_some())),
        Observation::SyncStatsWaits => {
            s.has_waits() || s.workload().is_some_and(|w| w.queries.iter().any(|q| !q.waits.is_empty()))
        }
        Observation::Spaces | Observation::Sequences | Observation::OperationalCounters => {
            s.has_native_observation(observation)
        }
    }
}

fn watched_long_enough<S: ScanEvidenceSource + ?Sized>(s: &S, profile: &Profile, own: &EngineEvidence<S>) -> bool {
    crate::settings::watched_long_enough(
        s.server(),
        s.workload(),
        s.taken_at(),
        s.sources(),
        own.policy.per_node_index_usage_source,
        s.indexes().into_iter().filter(|index| index.reads.is_some()).map(|index| index.counters_since.as_deref()),
        profile,
    )
}

/// What a check that waits for a week without reads can judge.
fn index_history<S: ScanEvidenceSource + ?Sized>(s: &S, profile: &Profile, own: &EngineEvidence<S>) -> CheckEvidence {
    use crate::index_findings::{justified_by_reads, links::index_subject_key, too_new};
    let mut judged = s.indexes();
    judged.retain(|index| justified_by_reads(index));
    if judged.is_empty() {
        return CheckEvidence::Available;
    }
    let too_short = || message!("evidence.index_usage_week").into();
    if !watched_long_enough(s, profile, own) {
        return CheckEvidence::Insufficient(too_short());
    }
    // Without earlier scans to look at, or after some that couldn't list the indexes, every index may have come since.
    // There is nothing to judge then, and what the check reported before isn't gone.
    let mut counted = judged.iter().filter(|index| index.reads.is_some()).peekable();
    if counted.peek().is_some() && counted.all(|index| too_new(index, s.taken_at())) {
        return CheckEvidence::Insufficient(message!("evidence.index_usage_new").into());
    }
    // Nor is it gone for a table whose own counters started over, or for an index that one node of a cluster didn't count.
    let counted_days =
        |index: &IndexStat| crate::settings::days_between(index.counters_since.as_deref()?, s.taken_at());
    judged.retain(|index| counted_days(index).is_some_and(|days| !super::absence_is_supported(Some(days))));
    if judged.is_empty() {
        return CheckEvidence::Available;
    }
    let findings = judged.iter().flat_map(|index| {
        [
            FindingId::new(&SharedCheck::UnusedIndex.id(), &index.qualified_table()),
            FindingId::new(&SharedCheck::OverlappingIndex.id(), &index_subject_key(index)),
        ]
    });
    match findings.collect::<Result<BTreeSet<_>, _>>() {
        Ok(findings) => CheckEvidence::AllBut { findings: findings.into_iter().collect(), reason: too_short() },
        Err(_) => CheckEvidence::Insufficient(too_short()),
    }
}

/// What can be judged about the indexes that nobody read so far.
fn unread_indexes<S: ScanEvidenceSource + ?Sized>(s: &S, profile: &Profile, own: &EngineEvidence<S>) -> CheckEvidence {
    use crate::index_findings::unread_so_far;
    let mut unread = s.indexes();
    let is_counted = unread.iter().any(|index| index.reads.is_some());
    unread.retain(|index| unread_so_far(index, profile.every_index_matters()) == Some(true));
    if is_counted && unread.is_empty() {
        return CheckEvidence::Available;
    }
    // Nobody added up the time over the restarts, so only the counters themselves can say it.
    if unread.iter().all(|index| index.unread_days.is_none()) {
        return index_history(s, profile, own);
    }
    let all = unread.len();
    unread.retain(|index| !super::absence_is_supported(index.unread_days));
    all_but_unread(&unread, all, message!("evidence.index_usage_week").into())
}

fn unread_index_sizes<S: ScanEvidenceSource + ?Sized>(s: &S, profile: &Profile) -> CheckEvidence {
    use crate::index_findings::unread_so_far;
    let mut unread = s.indexes();
    unread.retain(|index| unread_so_far(index, profile.every_index_matters()) != Some(false));
    let all = unread.len();
    unread.retain(|index| unread_so_far(index, profile.every_index_matters()).is_none());
    all_but_unread(&unread, all, message!("evidence.index_sizes").into())
}

/// Leaves the tables of these indexes open, or everything if there is no other index that nobody read.
fn all_but_unread(open: &[&IndexStat], all: usize, reason: LocalizedText) -> CheckEvidence {
    let tables = open.iter().map(|index| index.qualified_table());
    all_but(SharedCheck::UnusedIndex, tables, open.len() < all, reason)
}

fn time_of_full_reads<S: ScanEvidenceSource + ?Sized>(s: &S) -> CheckEvidence {
    let time_is_known = s.workload().is_some_and(|workload| !workload.window_unknown());
    if time_is_known && workload_absence_problem(s).is_none() {
        return CheckEvidence::Available;
    }
    let (open, judged): (Vec<_>, Vec<_>) =
        s.tables().into_iter().partition(|table| crate::full_reads::up_to_its_statements(table, s.taken_at()));
    let tables = open.iter().map(|table| table.qualified());
    all_but(SharedCheck::ScanHeavy, tables, !judged.is_empty(), message!("evidence.full_reads_untimed").into())
}

/// Leaves the findings of a check about these tables open, or the whole check if it judged nothing else.
fn all_but(
    check: SharedCheck,
    tables: impl Iterator<Item = String>,
    judged_others: bool,
    reason: LocalizedText,
) -> CheckEvidence {
    match tables.map(|table| FindingId::new(&check.id(), &table)).collect::<Result<BTreeSet<_>, _>>() {
        Ok(findings) if findings.is_empty() => CheckEvidence::Available,
        Ok(findings) if judged_others => CheckEvidence::AllBut { findings: findings.into_iter().collect(), reason },
        _ => CheckEvidence::Insufficient(reason),
    }
}

fn no_workload_reason<S: ScanEvidenceSource + ?Sized>(s: &S) -> LocalizedText {
    missing_workload_source(s.server()).unwrap_or_else(|| message!("evidence.no_history").into())
}

/// Why the server has no source with the numbers of its statements, if the scan looked for one.
pub fn missing_workload_source(server: &ServerInfo) -> Option<LocalizedText> {
    let missing = server.missing.iter().find(|missing| missing.capability.is_workload_source())?;
    Some(missing.reason.message().into())
}

pub fn workload_absence_problem<S: ScanEvidenceSource + ?Sized>(s: &S) -> Option<LocalizedText> {
    match super::workload_gap(s.workload()?, s.sources())? {
        super::WorkloadGap::Source { name, outcome } => source_gap(std::slice::from_ref(outcome), &[name]),
        super::WorkloadGap::ObservedPopulation => Some(message!("pipeline.note.runtime_population_observed").into()),
    }
}

fn assessed_query_ids<S: ScanEvidenceSource + ?Sized>(
    s: &S,
    measure: QueryMeasure,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
    plans_of_day: Option<&PlansOfDay>,
) -> Vec<String> {
    let Some(w) = s.workload() else { return Vec::new() };
    w.queries
        .iter()
        .enumerate()
        .filter(|(position, q)| {
            let costs: Option<&QueryCosts> = q.costs.as_ref().map(AsRef::as_ref);
            match measure {
                QueryMeasure::Timeline => timeline_is_measured(w.timeline.as_ref(), q.trend.as_ref()),
                QueryMeasure::PlanVariants => plans_of_query(q, plans_of_day) == PlansKnown::Well,
                QueryMeasure::Variance => variance_is_measured(q.stddev_time_ms, q.max_time_ms, q.executions),
                QueryMeasure::ParameterSpread => {
                    comparable_plans(q).len() >= 2 || parameter_spread_is_measured(q.spread.as_ref())
                }
                QueryMeasure::Failures => costs.is_some_and(|costs| {
                    costs.failed.is_some() && (costs.aborted.is_some() || !own.policy.counts_cancelled_runs)
                }),
                QueryMeasure::Planning => costs.is_some_and(|costs| costs.plan_ms.is_some()),
                QueryMeasure::Jit => costs.is_some_and(|costs| costs.jit_ms.is_some()),
                QueryMeasure::LogBytes => {
                    crate::workload_finding::workload_is_dated(w, s.server(), engine.profile())
                        && costs.is_some_and(|costs| {
                            let told = costs.log_share.is_some() && q.rows.is_some();
                            costs.log_bytes.is_some_and(|bytes| bytes <= 0.0 || told)
                        })
                }
                QueryMeasure::Rows => q.rows_per_execution().is_some(),
                QueryMeasure::Histograms => s.has_histograms() && s.guesses_are_known(*position),
                QueryMeasure::ParallelWorkers => costs.is_some_and(|costs| {
                    costs.parallel_workers.as_ref().and_then(|workers| workers.counts()).is_some()
                }),
                QueryMeasure::InternalRetries => own.counts_retries(s, &q.id),
                QueryMeasure::TemporaryWork => {
                    q.temporary_work.as_ref().is_some_and(StatementTemporaryWork::has_measurements)
                }
                QueryMeasure::Waits(class) => q.measured_wait_ms(class).is_some(),
                QueryMeasure::Plans => q.plan.is_some(),
                QueryMeasure::FilteredScans => q.plan.is_some() && s.filtered_scans_are_measured(*position, engine),
                QueryMeasure::RoundTrips => {
                    w.measurement_hours().is_some_and(|hours| hours > 0.0)
                        && (q.executions <= 0.0 || q.rows_handled_per_execution().is_some())
                }
                QueryMeasure::Work
                | QueryMeasure::Shares(_)
                | QueryMeasure::FamiliesOrPlanCache
                | QueryMeasure::ContendedTime
                | QueryMeasure::GrowingWork
                | QueryMeasure::CapturedPlans => true,
            }
        })
        .map(|(_, q)| q.id.clone())
        .collect()
}

impl Requirement<'_> {
    fn assess<S: ScanEvidenceSource + ?Sized>(
        &self,
        s: &S,
        engine: EngineAccess,
        own: &EngineEvidence<S>,
        beside: Beside<'_>,
    ) -> CheckEvidence {
        use CheckEvidence::*;
        let insufficient = |why: Message| Insufficient(why.into());
        let policy = own.policy;
        match self {
            Self::Observed(observation, sources) => {
                let sources = match observation {
                    Observation::OperationalCounters if sources.is_empty() => policy.operational_sources,
                    _ => *sources,
                };
                assess_observed(s, policy, has_observation(s, *observation), sources)
            }
            Self::Separate(questions) => separate(questions.iter().map(|one| one.assess(s, engine, own, beside))),
            Self::Additional(sources) => match beside.observed {
                Some(observed) => assess_observed(s, policy, observed, sources),
                None => Unavailable(message!("evidence.source_not_recorded").into()),
            },
            Self::Source(name) => recorded_source(s, name),
            Self::IndexCatalog => {
                let incomplete =
                    |reason: LocalizedText| message!("evidence.schema_incomplete", reason = &reason).into();
                match catalog_of(s, engine, own, &|_, _| true) {
                    Unavailable(reason) => Unavailable(incomplete(reason)),
                    Insufficient(reason) => Insufficient(incomplete(reason)),
                    evidence => evidence,
                }
            }
            Self::ForeignKeys if !s.has_foreign_keys() => {
                if [sources::FOREIGN_KEYS, sources::CATALOG].iter().any(|name| {
                    source_outcome(s.sources(), name).is_some_and(|o| {
                        matches!(o.state, SourceState::Collected | SourceState::Empty | SourceState::NotApplicable)
                    })
                }) {
                    NotApplicable(message!("evidence.no_foreign_keys").into())
                } else {
                    insufficient(message!("evidence.foreign_keys_unestablished"))
                }
            }
            Self::ForeignKeys if !s.unindexed_foreign_keys_are_sized() => {
                insufficient(message!("evidence.tables_unmeasured"))
            }
            Self::ForeignKeys => Available,
            Self::IndexHistory | Self::UnreadIndexes if s.index_usage_scope().is_none() => {
                insufficient(message!("evidence.index_usage_scope"))
            }
            Self::IndexHistory => index_history(s, engine.profile(), own),
            Self::UnreadIndexes => unread_indexes(s, engine.profile(), own),
            Self::UnreadIndexSizes => unread_index_sizes(s, engine.profile()),
            Self::TimeOfFullReads => time_of_full_reads(s),
            Self::Query(measure) => query(*measure, s, engine, own, beside.plans_of_day),
            Self::Tables(measure) => tables(*measure, s, policy),
            Self::Posture(measure) => posture_evidence(*measure, s, policy),
            Self::Statistics => {
                if let Some(evidence) = unread(s, policy, &[sources::STATISTICS, sources::TABLES]) {
                    return evidence;
                }
                // Changes are counted for each statistic, by a source of its own, or else for each table. The
                // statistics of an engine without that source only say that they exist.
                let counted_apart = source_outcome(s.sources(), sources::STATISTICS)
                    .is_some_and(|read| matches!(read.state, SourceState::Collected | SourceState::Empty));
                if counted_apart || (!s.tables_empty() && s.all_tables_measured(TableMeasure::Changes)) {
                    Available
                } else {
                    insufficient(message!("evidence.statistics_incomplete"))
                }
            }
            Self::CurrentDatabaseQueue(key) => {
                let Some(pressure) = s.pressure() else {
                    return Unavailable(message!("evidence.pressure_missing").into());
                };
                match pressure_signal(pressure, key) {
                    None => insufficient(message!("evidence.pressure_signal_missing")),
                    Some(signal) if signal.current_database_queue().is_some() => Available,
                    Some(_) => insufficient(message!("evidence.pressure_scope")),
                }
            }
            Self::WholeServer(keys) => whole_server(s.pressure(), keys),
            Self::RoomForRequests => match policy.room_for_requests {
                Some(RoomForRequests::Queue { waiting, waited }) => {
                    match Requirement::CurrentDatabaseQueue(waiting).assess(s, engine, own, beside) {
                        Available => total_since_start(s, waited),
                        unknown => unknown,
                    }
                }
                Some(RoomForRequests::MostConnections) => {
                    whole_server(s.pressure(), &[signal_id::CONNECTIONS, signal_id::MAX_USED_CONNECTIONS])
                }
                Some(RoomForRequests::ConnectionsNow { source }) => {
                    match s.pressure().map(|pressure| pressure_signal(pressure, signal_id::CONNECTIONS)) {
                        None => Unavailable(message!("evidence.pressure_missing").into()),
                        Some(None) => match source_gap(s.sources(), &[source]) {
                            Some(reason) => Unavailable(reason),
                            None => insufficient(message!("evidence.pressure_signal_missing")),
                        },
                        Some(Some(_)) => insufficient(message!("evidence.connections_now")),
                    }
                }
                None => insufficient(message!("evidence.undeclared")),
            },
            Self::Pressure { signal, timed_files, complete } => {
                let Some(p) = s.pressure() else {
                    return Unavailable(message!("evidence.pressure_missing").into());
                };
                if let Some(key) = signal {
                    let Some(reading) = pressure_signal(p, key) else {
                        return insufficient(message!("evidence.pressure_signal_missing"));
                    };
                    if !reading.value.is_finite() || reading.status == SignalStatus::Info {
                        return insufficient(message!("evidence.pressure_scope"));
                    }
                }
                if *timed_files {
                    let assessed = storage_evidence(s, p);
                    if !matches!(assessed, Available) {
                        return assessed;
                    }
                }
                if *complete { Available } else { insufficient(message!("evidence.incomplete_coverage")) }
            }
            Self::Replicas if s.pressure().is_none() => Unavailable(message!("evidence.pressure_missing").into()),
            Self::Replicas => {
                let gap = source_gap(s.sources(), &[sources::REPLICATION]);
                Insufficient(gap.unwrap_or_else(|| message!("evidence.incomplete_coverage").into()))
            }
            Self::Settings | Self::SettingsGroup(_) if !s.has_settings() => {
                insufficient(message!("evidence.no_settings"))
            }
            Self::SettingsGroup(group) => {
                let read = source_outcome(s.sources(), group)
                    .is_some_and(|group| matches!(group.state, SourceState::Collected | SourceState::Empty));
                group_gap(s, group)
                    .or_else(|| gap(s, policy, &[sources::SETTINGS]).filter(|_| !(read && settings_are_incomplete(s))))
                    .map_or(Available, Insufficient)
            }
            Self::TimeAtLimits => match s.pressure().map(|pressure| &pressure.limits) {
                None => Unavailable(message!("evidence.pressure_missing").into()),
                Some(None) => insufficient(message!("evidence.incomplete_coverage")),
                Some(Some(limits))
                    if !limits.is_empty()
                        && limits
                            .iter()
                            .all(|limit| super::limit_is_measured(limit.measured_seconds, limit.span_seconds)) =>
                {
                    Available
                }
                Some(Some(_)) => insufficient(message!("evidence.limits_too_short")),
            },
            Self::RepeatedWaits | Self::SampledHours => Available,
            Self::Deadlocks if s.deadlocks().is_none() => insufficient(message!("evidence.no_deadlocks")),
            Self::ConfigurationApplicability => match own.settings_problem(s) {
                Some(problem) => Insufficient(problem),
                None => settings_in_doubt(s, policy),
            },
            Self::Settings => settings_gap(s, policy)
                .or_else(|| {
                    let mut every = policy.settings_sources.iter().filter(|(_, needed)| *needed == NeededBy::Every);
                    every.find_map(|(source, _)| gap(s, policy, &[source]))
                })
                .or_else(|| {
                    gap(s, policy, &[sources::TABLES, sources::CATALOG, sources::STATISTICS, sources::WORKLOAD])
                })
                .map(Insufficient)
                .unwrap_or(Available),
            Self::Deadlocks => unread(s, policy, &[sources::DEADLOCKS]).unwrap_or_else(|| {
                let Some(d) = s.deadlocks() else {
                    return insufficient(message!("evidence.no_deadlocks"));
                };
                if !d.is_about(beside.whole_server) {
                    insufficient(message!("evidence.deadlocks.database_scope"))
                } else if d.recent_only || d.counted.is_some() || d.note.is_some() {
                    insufficient(message!("evidence.deadlock_sample"))
                } else {
                    Available
                }
            }),
            Self::Unknown => insufficient(message!("evidence.incomplete_coverage")),
            Self::Incomplete(key) => insufficient(Message::catalog(key, &[])),
        }
    }
}

/// A number that nobody read, one that ran backwards and one that a restart or a reset cut short leave the answer open.
fn whole_server(pressure: Option<&Pressure>, keys: &[&str]) -> CheckEvidence {
    let insufficient = |why: Message| CheckEvidence::Insufficient(why.into());
    let Some(pressure) = pressure else {
        return CheckEvidence::Unavailable(message!("evidence.pressure_missing").into());
    };
    let mut covered = None;
    for key in keys {
        let Some(signal) = pressure_signal(pressure, key) else {
            return insufficient(message!("evidence.pressure_signal_missing"));
        };
        let hours = signal.counted_hours.filter(|hours| *hours >= RATE_MIN_HOURS);
        let is_of_database = signal.measurement_scope == Some(MeasurementScope::Database);
        let is_measured = signal.value.is_finite() && signal.value >= 0.0;
        if is_of_database || !is_measured || hours.is_none() && signal.scope != SignalScope::Now {
            return insufficient(message!("evidence.whole_server_uncounted"));
        }
        covered = covered.into_iter().chain(hours).reduce(f64::min);
    }
    let Some(hours) = covered else { return insufficient(message!("evidence.whole_server_uncounted")) };
    let time = MessageValue::Duration(hours * 3_600_000.0);
    CheckEvidence::OfWholeServer(message!("evidence.whole_server", time = time).into())
}

/// A total answers for the time before this moment. That needs its start, and an hour of counting.
fn total_since_start<S: ScanEvidenceSource + ?Sized>(s: &S, key: &str) -> CheckEvidence {
    match s.pressure().and_then(|pressure| pressure_signal(pressure, key)) {
        None => CheckEvidence::Insufficient(message!("evidence.pressure_signal_missing").into()),
        Some(total) if total.hours_at_most(s.taken_at()).is_some_and(|hours| hours >= RATE_MIN_HOURS) => {
            CheckEvidence::Available
        }
        Some(_) => CheckEvidence::Insufficient(message!("evidence.whole_server_uncounted").into()),
    }
}

fn pressure_signal<'a>(pressure: &'a Pressure, key: &str) -> Option<&'a Signal> {
    pressure.signal(&culprit_model::MetricKey::parse(key).ok()?)
}

fn recorded_source<S: ScanEvidenceSource + ?Sized>(s: &S, name: &str) -> CheckEvidence {
    use CheckEvidence::*;
    let Some(o) = source_outcome(s.sources(), name) else {
        return Insufficient(message!("evidence.source_outcome_missing").into());
    };
    match o.state {
        SourceState::Collected | SourceState::Empty => Available,
        SourceState::Partial => Insufficient(reason_of(o, || message!("evidence.named_source_partial", name = name))),
        SourceState::Unavailable => {
            Unavailable(reason_of(o, || message!("evidence.named_source_unavailable", name = name)))
        }
        SourceState::NotApplicable => {
            NotApplicable(reason_of(o, || message!("evidence.named_source_not_applicable", name = name)))
        }
    }
}

fn assess_observed<S: ScanEvidenceSource + ?Sized>(
    s: &S,
    policy: EvidencePolicy,
    known: bool,
    names: &[&str],
) -> CheckEvidence {
    use CheckEvidence::*;
    if let Some(evidence) = unread(s, policy, names) {
        return match evidence {
            Unavailable(reason) if known => Insufficient(reason),
            evidence => evidence,
        };
    }
    if known {
        return Available;
    }
    if !names.is_empty()
        && names
            .iter()
            .all(|name| source_outcome(s.sources(), name).is_some_and(|o| o.state == SourceState::NotApplicable))
    {
        return NotApplicable(
            source_outcome(s.sources(), names[0])
                .and_then(|o| o.reason.clone())
                .unwrap_or_else(|| message!("evidence.source_not_applicable").into()),
        );
    }
    Insufficient(message!("evidence.source_not_recorded").into())
}

fn query<S: ScanEvidenceSource + ?Sized>(
    measure: QueryMeasure,
    s: &S,
    engine: EngineAccess,
    own: &EngineEvidence<S>,
    plans_of_day: Option<&PlansOfDay>,
) -> CheckEvidence {
    use CheckEvidence::*;
    let insufficient = |why: Message| Insufficient(why.into());
    let Some(workload) = s.workload() else {
        let reason = no_workload_reason(s);
        return if matches!(measure, QueryMeasure::FamiliesOrPlanCache) && s.has_plan_cache() {
            Insufficient(reason)
        } else {
            Unavailable(reason)
        };
    };
    if matches!(measure, QueryMeasure::ContendedTime) {
        return match workload.contributors.as_ref().and_then(|ranked| ranked.contended.as_ref()) {
            None => insufficient(message!("evidence.unmeasured")),
            Some(day) if f64::from(day.read) < PER_DAY_MIN_HOURS => insufficient(message!(
                "evidence.too_few_hours",
                read = day.read,
                hours = day.hours,
                least = PER_DAY_MIN_HOURS
            )),
            Some(_) => Available,
        };
    }
    if matches!(measure, QueryMeasure::GrowingWork) {
        let Some(growing) = workload.contributors.as_ref().and_then(|ranked| ranked.growing.as_ref()) else {
            return insufficient(message!("evidence.too_few_weeks"));
        };
        let is_listed = |statement| workload.queries.iter().any(|query| query.statement.as_ref() == Some(statement));
        let are_listed = growing.iter().filter_map(|work| work.statement.as_ref()).all(is_listed);
        return if are_listed { Available } else { insufficient(message!("evidence.grown_statement_left_out")) };
    }
    let query_count = workload.queries.len();
    if query_count == 0 {
        return insufficient(message!("evidence.no_statements"));
    }
    if matches!(measure, QueryMeasure::CapturedPlans) {
        if !workload.queries.iter().all(|q| q.plan.is_some()) {
            return insufficient(message!("evidence.some_plans"));
        }
        return insufficient(message!("evidence.captured_plans"));
    }
    if matches!(measure, QueryMeasure::Timeline)
        && let Some(problem) = timeline_problem(workload.timeline.as_ref())
    {
        return insufficient(problem);
    }
    if let Some(reason) = workload_absence_problem(s) {
        return Insufficient(reason);
    }
    let is_ranked_by = |measures: &[WorkMeasure]| {
        workload.contributors.as_ref().is_some_and(|ranked| measures.iter().all(|&measure| ranked.knows(measure)))
    };
    if !workload.ranking_is_whole() || matches!(measure, QueryMeasure::Shares(measures) if !is_ranked_by(measures)) {
        return insufficient(message!("evidence.unmeasured"));
    }
    if matches!(measure, QueryMeasure::FamiliesOrPlanCache)
        && let Unavailable(reason) | Insufficient(reason) | NotApplicable(reason) =
            recorded_source(s, sources::QUERY_FAMILIES)
    {
        return Insufficient(reason);
    }
    if matches!(measure, QueryMeasure::FamiliesOrPlanCache)
        && let Some(source) = own.policy.source_of(OwnAnswer::PlanCache)
    {
        let unread = match recorded_source(s, source) {
            Unavailable(reason) | Insufficient(reason) => Some(reason),
            Available if !s.has_plan_cache() => Some(message!("evidence.unmeasured").into()),
            _ => None,
        };
        if let Some(reason) = unread {
            return match culprit_model::FindingId::new(&SharedCheck::QueryFamily.id(), PLAN_CACHE_SUBJECT) {
                Ok(finding) => AllBut { findings: vec![finding], reason },
                Err(_) => Insufficient(reason),
            };
        }
    }
    let detail_sources: &[&str] = match measure {
        QueryMeasure::Waits(_) => &[sources::QUERY_WAITS],
        QueryMeasure::Failures => &[sources::QUERY_COSTS, sources::QUERY_ERRORS],
        QueryMeasure::Planning | QueryMeasure::Jit | QueryMeasure::LogBytes => &[sources::QUERY_COSTS],
        QueryMeasure::Histograms => &[sources::HISTOGRAMS],
        _ => &[],
    };
    if let Some(reason) = gap(s, own.policy, detail_sources) {
        return Insufficient(reason);
    }
    let assessed = assessed_query_ids(s, measure, engine, own, plans_of_day);
    if matches!(
        measure,
        QueryMeasure::Work | QueryMeasure::Shares(_) | QueryMeasure::RoundTrips | QueryMeasure::Histograms
    ) && assessed.len() == query_count
    {
        Available
    } else if assessed.len() == query_count {
        Queries { assessed, reason: None }
    } else if matches!(measure, QueryMeasure::PlanVariants)
        && workload.queries.iter().any(|query| plans_of_query(query, plans_of_day) == PlansKnown::ButForcing)
    {
        let reason = message!("evidence.forcing_unknown").into();
        if assessed.is_empty() { Insufficient(reason) } else { Queries { assessed, reason: Some(reason) } }
    } else if assessed.is_empty() && matches!(measure, QueryMeasure::PlanVariants) {
        insufficient(message!("evidence.no_plan_variants"))
    } else if assessed.is_empty() {
        insufficient(message!("evidence.unmeasured"))
    } else {
        Queries { assessed, reason: Some(message!("evidence.some_unmeasured").into()) }
    }
}

fn tables<S: ScanEvidenceSource + ?Sized>(measure: TableMeasure, s: &S, policy: EvidencePolicy) -> CheckEvidence {
    use CheckEvidence::*;
    if let Some(evidence) = unread(s, policy, &[sources::TABLES, sources::CATALOG]) {
        return evidence;
    }
    let storage = matches!(measure, TableMeasure::Bloat | TableMeasure::HotUpdates);
    if storage && let Some(evidence) = unread(s, policy, &[sources::TABLE_STORAGE]) {
        return evidence;
    }
    if matches!(measure, TableMeasure::Capacity)
        && let Some(reason) = gap(s, policy, &[sources::PARTITIONS])
    {
        return Insufficient(reason);
    }
    let complete = !s.tables_empty() && s.all_tables_measured(measure);
    // Their usage counters ran for a known time, long enough for a daily number.
    let dated = |table: &&TableStat| crate::settings::table_counter_days(table, s.taken_at()).is_some();
    if complete && matches!(measure, TableMeasure::Scans | TableMeasure::Writes) && !s.tables().iter().all(dated) {
        return Insufficient(message!("evidence.tables_undated").into());
    }
    if complete
        || (s.tables_empty()
            && [sources::TABLES, sources::CATALOG]
                .iter()
                .any(|n| source_outcome(s.sources(), n).is_some_and(|o| o.state == SourceState::Empty)))
    {
        Available
    } else {
        Insufficient(message!("evidence.tables_unmeasured").into())
    }
}

fn posture_evidence<S: ScanEvidenceSource + ?Sized>(
    measure: PostureMeasure,
    s: &S,
    policy: EvidencePolicy,
) -> CheckEvidence {
    use CheckEvidence::*;
    let measured = s.posture().is_some_and(|posture| measures(posture, measure));
    // A read that was asked this question says more than that nobody answered it.
    if !measured
        && let Some(source) = policy.source_of(OwnAnswer::Posture(measure))
        && let Some(reason) = source_gap(s.sources(), &[source])
    {
        return Unavailable(reason);
    }
    if let Some(evidence) = unread(s, policy, &[POSTURE_SOURCE]) {
        return evidence;
    }
    let is_audited = s.posture().and_then(|posture| posture.auditing_enabled);
    if matches!(measure, PostureMeasure::Auditing)
        && is_audited.is_none()
        && let Some(evidence) = unread(s, policy, &[AUDIT_TRAIL_SOURCE])
    {
        return evidence;
    }
    if measured { Available } else { Insufficient(message!("evidence.posture_unmeasured").into()) }
}

fn measures(posture: &PostureSnapshot, measure: PostureMeasure) -> bool {
    match measure {
        PostureMeasure::PublicEndpoint => posture.public_network_access.is_some(),
        PostureMeasure::TransportEncryption => posture.tls_enforced.is_some() || posture.unencrypted_sessions.is_some(),
        PostureMeasure::PasswordAuth => posture.password_auth_enabled.is_some(),
        PostureMeasure::Auditing => posture.auditing_enabled.is_some(),
        PostureMeasure::BackupRetention => {
            posture.backup_retention_days.is_some()
                || posture.last_full_backup_days.is_some()
                || posture.days_without_full_backup.is_some()
        }
        PostureMeasure::IntegrityCheck => {
            posture.last_integrity_check_days.is_some()
                || posture.days_without_integrity_check.is_some()
                || posture.page_checksums.is_some()
        }
    }
}

impl ScanEvidenceSource for SnapshotBase {
    type Plan = PortablePlan;
    type Costs = QueryCosts;
    type Variant = PlanVariant;
    type Wait = WaitStat;

    fn sources(&self) -> &[SourceOutcome] {
        &self.fields().sources
    }

    fn server(&self) -> &ServerInfo {
        &self.fields().server
    }

    fn identity(&self) -> Option<&DatabaseIdentity> {
        self.fields().identity.as_ref()
    }

    fn taken_at(&self) -> &str {
        self.fields().taken_at.as_str()
    }

    fn workload(&self) -> Option<&EvidenceWorkload<Self>> {
        self.fields().workload.as_ref()
    }

    fn pressure(&self) -> Option<&Pressure> {
        self.fields().pressure.as_ref()
    }

    fn deadlocks(&self) -> Option<&DeadlockReport> {
        self.fields().deadlocks.as_ref()
    }

    fn has_foreign_keys(&self) -> bool {
        !self.fields().foreign_keys.is_empty()
    }

    fn unindexed_foreign_keys_are_sized(&self) -> bool {
        self.fields()
            .foreign_keys
            .iter()
            .all(|key| self.table(&key.schema, &key.table).is_some_and(|table| table.rows.is_some()))
    }

    fn has_settings(&self) -> bool {
        !self.fields().settings.is_empty()
    }

    fn has_histograms(&self) -> bool {
        self.fields().histograms.is_some()
    }

    fn guesses_are_known(&self, position: usize) -> bool {
        let fields = self.fields();
        let tables = fields.tables.iter().map(|table| (table.schema.as_str(), table.name.as_str(), table.rows));
        self.queries().get(position).and_then(|query| query.plan.as_ref()).is_some_and(|plan| {
            crate::guessed_filters::guesses_are_known(plan, &fields.server.engine, &fields.server.database, tables)
        })
    }

    fn has_waits(&self) -> bool {
        let waits = &self.fields().waits;
        !waits.is_empty() && waits.iter().all(|wait| wait.wait_ms.is_some())
    }

    fn indexes(&self) -> Vec<&IndexStat> {
        self.fields().indexes.iter().collect()
    }

    fn tables_empty(&self) -> bool {
        self.fields().tables.is_empty()
    }

    fn all_tables_measured(&self, measure: TableMeasure) -> bool {
        self.fields().tables.iter().all(|t| {
            table_is_measured(TableMeasureFacts::from(t), measure, || {
                crate::index_findings::table_write_total(Some(t), self.indexes_on(&t.schema, &t.name)).is_some()
            })
        })
    }

    fn tables(&self) -> Vec<&TableStat> {
        self.fields().tables.iter().collect()
    }
}

#[cfg(test)]
mod tests;
