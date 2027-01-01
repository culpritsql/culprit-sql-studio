//! Portable derived-diagnosis leaf types and coverage states.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    Capability, CheckId, CheckStatus, ClientName, OriginalDigest,
    runtime_measurement::{NativeMeasurementKey, StatementReferences},
};

pub mod runtime;

#[derive(Clone, Debug, Serialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CollectedQueryInput {
    pub query_id: String,
    pub references: StatementReferences,
    pub measurements: Vec<NativeMeasurementKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CollectedRuntimeTimeTotal {
    Complete {
        total_ms: f64,
    },
    /// A missing mean, unrepresentable execution multiplier or invalid derived sum cannot become zero cost.
    Incomplete,
}
#[derive(Clone, Debug, Serialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CollectedQueryRuntimeTotals {
    pub executions: String,
    pub query_identities: String,
    pub duration: CollectedRuntimeTimeTotal,
    pub cpu: CollectedRuntimeTimeTotal,
}

pub fn valid_derived_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CollectedAnalysisLimit {
    MissingCurrentServerMetadata,
    MissingSchema,
    MissingSettings,
    MissingResourceMeasurements,
    MissingQueryDefinition,
    MissingPlanDefinition,
    QueryTextUnavailable,
    /// The server keeps only the beginning of a long statement.
    QueryTextCut,
    /// The server counted the statement for one user, and its SQL comes from a session of another one. Both have the same
    /// ID, but the tables can be different ones with the same names.
    QueryTextOfAnotherUser,
    PlanUnavailable,
    UnknownStatementOrigin,
    CounterPrecision,
    /// The source removed or restarted counters in the interval, or that can't be ruled out. The work is at least this
    /// much.
    CountersLost,
    RuntimeBounds,
    RuntimeDenominatorUnavailable,
    DurationUnavailable,
    MetricNotProjected,
    WaitSemanticsUnavailable,
    WaitCaptureDisabled,
    WaitCaptureUnavailable,
    WaitIntervalCoverageUnverified,
    WaitFamilyIncomplete,
    UnknownWaitCategory,
    WaitWithoutRuntime,
    ExecutableFixPrerequisitesUnknown,
    ExecutionPopulationUnknown,
}

/// The part of an analysis that a limitation is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum LimitedPart {
    /// A saved row, by its ID.
    Row(OriginalDigest),
    Query(String),
    Plan(String),
    Finding(String),
}

#[derive(Clone, Debug, Serialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CollectedAnalysisLimitation {
    /// Without it, the limitation is about the whole analysis.
    pub about: Option<LimitedPart>,
    pub reason: CollectedAnalysisLimit,
}

impl CollectedAnalysisLimitation {
    pub fn new(about: Option<LimitedPart>, reason: CollectedAnalysisLimit) -> Self {
        Self { about, reason }
    }

    /// `row` is the ID of the row, if the collector gave it one.
    pub fn of_row(row: Option<impl Into<OriginalDigest>>, reason: CollectedAnalysisLimit) -> Self {
        Self::new(row.map(|id| LimitedPart::Row(id.into())), reason)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CollectedQueryPopulation {
    Unknown,
    Unpartitioned,
    Population { identity: crate::NativeIdentity },
}

impl CollectedQueryPopulation {
    /// Only then the numbers of two hours belong to the same history.
    pub fn is_known(&self) -> bool {
        match self {
            Self::Unknown => false,
            Self::Unpartitioned => true,
            Self::Population { identity } => identity.is_valid(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DerivedDiagnosisCounts {
    pub incidents: u32,
    pub findings: u32,
    pub changes: u32,
}

impl DerivedDiagnosisCounts {
    pub fn total(self) -> Option<u32> {
        self.incidents.checked_add(self.findings)?.checked_add(self.changes)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedOutputGap {
    NoDiagnosticRevisions,
    AnalysisSourceUnavailable,
    CatalogComparisonUnavailable,
}

impl DerivedOutputGap {
    pub fn explanation(self) -> String {
        match self {
            Self::NoDiagnosticRevisions => crate::t!("view.synthesis.limit.no_incident_revisions"),
            Self::AnalysisSourceUnavailable => crate::t!("view.synthesis.limit.analysis_source"),
            Self::CatalogComparisonUnavailable => crate::t!("view.synthesis.limit.catalog_comparison"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedOutputCoverage {
    Evaluated,
    /// A check reads such captures, but this one lacks what it needs.
    ContextUnavailable {
        reason: DerivedOutputGap,
    },
    /// No check looks for findings in such a capture, and none has to.
    EvidenceOnly {
        used_for: EvidenceUse,
    },
    /// Such a capture could give findings, but no check reads it yet.
    AwaitsCheck {
        /// The checks that it is meant for. Empty until one is chosen.
        checks: Vec<CheckId>,
    },
}

/// What a capture is collected for, when no check looks for findings in it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum EvidenceUse {
    /// It explains incidents.
    Incidents,
    /// It adds to other captures, for example the text of a statement.
    OtherCaptures,
    /// It has a report of its own.
    Report,
    /// It describes a server or a pool, and the checks look at one database.
    SharedResource,
}

impl EvidenceUse {
    pub fn explanation(self) -> String {
        match self {
            Self::Incidents => crate::t!("view.synthesis.limit.evidence_incidents"),
            Self::OtherCaptures => crate::t!("view.synthesis.limit.evidence_other_captures"),
            Self::Report => crate::t!("view.synthesis.limit.evidence_report"),
            Self::SharedResource => crate::t!("view.synthesis.limit.evidence_shared_resource"),
        }
    }
}

impl DerivedOutputCoverage {
    fn accepts_count(&self, count: u32) -> bool {
        matches!(self, Self::Evaluated) || count == 0
    }

    fn limitation(&self) -> Option<String> {
        Some(match self {
            Self::Evaluated => return None,
            Self::ContextUnavailable { reason } => reason.explanation(),
            Self::EvidenceOnly { used_for } => used_for.explanation(),
            Self::AwaitsCheck { checks } if checks.is_empty() => {
                crate::t!("view.synthesis.limit.evidence_no_check")
            }
            Self::AwaitsCheck { checks } => {
                let names: Vec<_> = checks.iter().map(ToString::to_string).collect();
                crate::t!("view.synthesis.limit.evidence_awaits_check", checks = crate::format::list(&names))
            }
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DerivedOutputCoverageSet {
    pub incidents: DerivedOutputCoverage,
    pub findings: DerivedOutputCoverage,
    pub changes: DerivedOutputCoverage,
}

impl DerivedOutputCoverageSet {
    pub fn matches_counts(&self, counts: DerivedDiagnosisCounts) -> bool {
        self.incidents.accepts_count(counts.incidents)
            && self.findings.accepts_count(counts.findings)
            && self.changes.accepts_count(counts.changes)
    }

    /// Catalog wording is projected once in the same declared language as the derived output.
    pub fn limitations(&self) -> Vec<String> {
        [&self.incidents, &self.findings, &self.changes]
            .into_iter()
            .filter_map(DerivedOutputCoverage::limitation)
            .collect()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DerivedCheckEvaluation {
    pub check: String,
    pub status: CheckStatus,
    pub reason: Option<String>,
    pub missing: Vec<Capability>,
    /// Assessed query identities, never executions, incidents or a complete native workload count.
    pub assessed_queries: u32,
    /// How many cases the check found beyond the worst it lists. A finding it no longer lists may be one of them.
    pub unlisted: u32,
}

/// Selection and interpretation gaps are separate from EOF-completeness of available selected bodies.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedContextIssue {
    MissingOriginal,
    UnavailableOriginal,
    ContextLimit,
    UnqualifiedCatalogScope,
    UnknownCatalogClock,
    CatalogNotRetainedAsOf,
    CatalogDropped,
    PartialCatalog,
    AmbiguousCatalog,
    ChangedCatalogSubject,
    AcquisitionCatalogOnly,
    MaintenanceInactiveInRecovery,
    UnqualifiedPointScope,
    UnknownPointClock,
    PointNotRetainedNearObservation,
    PointOutsideObservationWindow,
    IndependentPointRole,
    AmbiguousPointContext,
    /// The sample saw an incident that didn't take its step, because this broke a rule of Culprit.
    RefusedIncident,
    UnknownServerTime,
}

impl DerivedContextIssue {
    pub fn explanation(self) -> String {
        self.message().render()
    }

    pub fn message(self) -> crate::i18n::Message {
        match self {
            Self::MissingOriginal => crate::message!("view.synthesis.context.missing_original"),
            Self::UnavailableOriginal => crate::message!("view.synthesis.context.unavailable_original"),
            Self::ContextLimit => crate::message!("view.synthesis.context.limit"),
            Self::UnqualifiedCatalogScope => crate::message!("view.synthesis.context.scope"),
            Self::UnknownCatalogClock => crate::message!("view.synthesis.context.clock"),
            Self::CatalogNotRetainedAsOf => crate::message!("view.synthesis.context.as_of"),
            Self::CatalogDropped => crate::message!("view.synthesis.context.catalog_dropped"),
            Self::PartialCatalog => crate::message!("view.synthesis.context.partial_catalog"),
            Self::AmbiguousCatalog => crate::message!("view.synthesis.context.ambiguous_catalog"),
            Self::ChangedCatalogSubject => crate::message!("view.synthesis.context.changed_subject"),
            Self::AcquisitionCatalogOnly => crate::message!("view.synthesis.context.acquisition_only"),
            Self::MaintenanceInactiveInRecovery => crate::message!("engine.collected_analysis.recovery_settings"),
            Self::UnqualifiedPointScope => crate::message!("view.synthesis.context.point_scope"),
            Self::UnknownPointClock => crate::message!("view.synthesis.context.point_clock"),
            Self::PointNotRetainedNearObservation => crate::message!("view.synthesis.context.point_missing"),
            Self::PointOutsideObservationWindow => crate::message!("view.synthesis.context.point_stale"),
            Self::IndependentPointRole => crate::message!("view.synthesis.context.point_role"),
            Self::AmbiguousPointContext => crate::message!("view.synthesis.context.point_ambiguous"),
            Self::RefusedIncident => crate::message!("view.synthesis.context.refused_incident"),
            Self::UnknownServerTime => crate::message!("view.synthesis.context.unknown_server_time"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedInputRole {
    Observation,
    Catalog,
    Revision,
    RelatedEvidence,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "clock", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedCatalogTime {
    Utc { at: String },
    NativeWithoutOffset { at: String },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DerivedCatalogProvenance {
    pub observed_from: String,
    pub observed_until: String,
    pub native_time: Option<DerivedCatalogTime>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DerivedDisplayContext {
    pub connection_alias: String,
    pub environment: Option<String>,
    /// An explicitly approved display label, never a native ownership key.
    pub database_name: Option<String>,
}

impl DerivedDisplayContext {
    pub fn is_valid(&self) -> bool {
        valid_derived_label(&self.connection_alias)
            && self.environment.as_deref().is_none_or(valid_derived_label)
            && self.database_name.as_deref().is_none_or(valid_derived_label)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedGuidance {
    HistoricalRequiresFreshVerification,
}

/// How far the cause of a case is known, from the least to the most.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedAttributionStatus {
    /// Nobody is known to be responsible. This is unknown, not proof that there is no cause.
    Unestablished,
    /// The responsible session, transaction or task is known, its statement isn't.
    ActorOnly,
    /// Several waited for each other in a ring, such as a deadlock. Each of them had a part, and none is the one to blame.
    Ring,
    /// Statements that may be responsible, each with a reason, or something else that likely had a part, such as a login. None
    /// of them is confirmed.
    CandidatesOnly,
    /// By text and plan, only 1 to 16 named statements can have taken the lock. The server doesn't say that one of them did.
    Narrowed,
    /// What is responsible is known, and it is no statement: a job, a setting, a change, maintenance or a limit.
    PartConfirmed,
    /// Evidence links a statement itself to the cause. It doesn't say that nothing else took part.
    StatementConfirmed,
}

impl DerivedAttributionStatus {
    pub fn is_about_a_proven_statement(self) -> bool {
        match self {
            Self::StatementConfirmed => true,
            Self::Unestablished
            | Self::ActorOnly
            | Self::Ring
            | Self::CandidatesOnly
            | Self::Narrowed
            | Self::PartConfirmed => false,
        }
    }

    /// Whoever shows the case shows those who waited for each other together, and calls none of them responsible.
    pub fn is_about_a_ring(self) -> bool {
        self == Self::Ring
    }
}

/// What the statement of an answer is in its case. The first ones say most.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum AnsweredStatementKind {
    Responsible,
    /// There is a reason why it may be responsible, and no proof.
    Supported,
    /// The same about a whole batch. Nobody knows which of its statements it was.
    SupportedBatch,
    /// One of a few statements is responsible, and nothing says which. Or two proofs name different ones.
    Possible,
    /// It took part in a ring: it waited for somebody else, while others waited for what its session had. Nobody in a ring
    /// is the one to blame.
    InRing,
    /// The same about a whole batch. Nobody knows which of its statements waited.
    InRingBatch,
    /// It waited itself, and others stood in line behind its request. Without somebody in front of it, nobody would have.
    InLine,
    /// It waited or failed.
    Suffered,
    /// The session of a participant ran it at that moment. It isn't blamed for anything.
    Current,
    Previous,
}

impl AnsweredStatementKind {
    /// Whether it says or suspects that this statement is the cause. A reader is told so only by a kind that does.
    pub fn blames(self) -> bool {
        match self {
            Self::Responsible | Self::Supported | Self::SupportedBatch | Self::Possible => true,
            Self::InRing | Self::InRingBatch | Self::InLine | Self::Suffered | Self::Current | Self::Previous => false,
        }
    }

    /// Its text is a whole batch.
    pub fn is_a_batch(self) -> bool {
        matches!(self, Self::SupportedBatch | Self::InRingBatch)
    }

    /// A proof is about one wait. Whether it settles the case is what the status of the case says, and nobody may say
    /// more than that.
    pub fn in_case(self, status: DerivedAttributionStatus) -> Self {
        if status.is_about_a_ring() && self.blames() {
            Self::Current
        } else if self == Self::Responsible && !status.is_about_a_proven_statement() {
            Self::Supported
        } else {
            self
        }
    }
}

/// What a sentence about a case may be used for.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedClaimKind {
    /// The server or its log says so.
    Observed,
    /// It speaks for a cause, and something else can still be the reason.
    Supports,
    /// It is possible, and nothing that was read speaks for it more than for something else.
    Hypothesis,
}

/// What a participant was in a case. One session can be several of these.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedParticipantRole {
    /// It waited, failed or was slow.
    Affected,
    /// The server ended it so that the others could go on. That doesn't make it responsible.
    Ended,
    /// Others waited for it while it waited itself.
    IntermediateBlocker,
    /// Others waited for it, and a complete reading shows that it waited for nobody.
    HeadBlocker,
    /// Others waited for it, and nobody could see whether it waited too. The chain may go on behind it.
    LastKnownBlocker,
    /// It held what the affected needed, such as a lock or a latch, without a chain of waits.
    Holder,
    /// The server keeps old data for it, such as the rows that its open transaction can still see. Nobody has to wait for it.
    Retainer,
    /// It used part of what ran short, such as memory, workers or the database's time.
    Contributor,
    /// It was there. Nothing says that it had a part in the cause.
    Context,
}

impl DerivedParticipantRole {
    /// Something happened to it. That alone gives it no part in the cause.
    pub fn is_victim(self) -> bool {
        match self {
            Self::Affected | Self::Ended => true,
            Self::IntermediateBlocker
            | Self::HeadBlocker
            | Self::LastKnownBlocker
            | Self::Holder
            | Self::Retainer
            | Self::Contributor
            | Self::Context => false,
        }
    }

    /// It didn't only wait, or was only there.
    pub fn had_part(self) -> bool {
        !self.is_victim() && self != Self::Context
    }
}

/// What can be responsible without being a statement or a session.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedPartKind {
    Job,
    Setting,
    SchemaChange,
    /// Work that the server does by itself or on a schedule, such as a vacuum, a merge or a checkpoint.
    Maintenance,
    /// What the service or the machine allows at most.
    ServiceLimit,
    /// All connections that have this application name.
    Application,
    /// All connections of this login, where nobody knows their application.
    Login,
    /// One server of a group that works together, such as a cluster or the replicas of a table.
    Member,
}

/// What a session did when it was read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedSessionState {
    Running,
    Waiting,
    /// It was committing. Only a commit counts, not a request that can also begin or roll back a transaction.
    Committing,
    /// It was beginning, committing or rolling back a transaction, and the server doesn't say which.
    TransactionRequest,
    Idle,
    IdleInTransaction,
}

/// What an object is whose lock somebody waited for.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedObjectKind {
    Table,
    View,
    Procedure,
    Function,
    Trigger,
    Other,
}

/// Why no reading shows a session that others waited for.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedUnseen {
    /// The login of the reading finds no such session: it may not see it, or the session has ended since.
    NotVisible,
    /// The session was there, and the reading has no row of it.
    NotListed,
    /// The server says that the session is there and whose it is. What it does, the login of the reading may not see.
    Withheld { user: Option<ClientName>, application: Option<ClientName> },
    /// It is connected to another node of the cluster, and each node lists only its own sessions.
    OnNode { node: String },
    /// Only a transaction is known, and no session of this node shows it as its own. A session that holds an advisory
    /// lock for as long as it is connected has a second transaction for it, and shows only one of the two.
    NoSessionShowsIt,
    /// Only a transaction is known. It runs, so it belongs to a session, and nobody said to which one.
    SessionNotKnown,
    /// A transaction that somebody prepared for a two-phase commit, so that no session works in it.
    Prepared(PreparedTransaction),
}

impl DerivedUnseen {
    /// The caller has established that both readings refer to the same owner. Keep what each learned.
    pub fn or_better(self, other: Self) -> Self {
        match (self, other) {
            (Self::NotVisible | Self::SessionNotKnown, other) => other,
            (Self::Prepared(known), Self::Prepared(answer)) => Self::Prepared(known.combine(answer)),
            (known, _) => known,
        }
    }

    /// Whether the login of the reading lacks a right, or may lack it.
    pub fn may_lack_a_right(&self) -> bool {
        matches!(self, Self::NotVisible | Self::SessionNotKnown | Self::Withheld { .. })
    }

    pub fn hide_secrets(&mut self) {
        match self {
            Self::Prepared(prepared) => prepared.hide_secrets(),
            Self::Withheld { user, application } => {
                user.iter_mut().chain(application).for_each(ClientName::hide_secrets);
            }
            Self::NotVisible
            | Self::NotListed
            | Self::OnNode { .. }
            | Self::NoSessionShowsIt
            | Self::SessionNotKnown => {}
        }
    }
}

/// What is known about a prepared transaction that has a lock. Those that say more come later.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PreparedTransaction {
    /// Nobody asked which one it is.
    NotAsked,
    /// The server didn't answer the question, or it doesn't let this login see it.
    NotTold,
    /// The server lists several, and nothing says which of them it is.
    OneOfSeveral,
    /// It ended before the server was asked.
    Ended,
    /// By this name the application that prepared it finds it. The two commands end it.
    Named { name: String, commit: String, roll_back: String },
}

impl PreparedTransaction {
    /// A focused answer can identify a transaction that a poll saw only by number. If the readings
    /// give competing names or commands, repeating either answer cannot make it safe to act on.
    fn combine(self, other: Self) -> Self {
        match (&self, &other) {
            (Self::Named { .. }, Self::Named { .. }) if self != other => Self::OneOfSeveral,
            (Self::OneOfSeveral, _) | (_, Self::OneOfSeveral) => Self::OneOfSeveral,
            _ => self.max(other),
        }
    }

    /// `name` as the server's commands take it.
    pub fn named(name: String, [commit, roll_back]: [&str; 2]) -> Self {
        let with_name = |command: &str| format!("{command} {name}");
        let (commit, roll_back) = (with_name(commit), with_name(roll_back));
        Self::Named { name, commit, roll_back }
    }

    pub fn hide_secrets(&mut self) {
        if let Self::Named { name, commit, roll_back } = self {
            crate::hide_secrets([name, commit, roll_back]);
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedTransactionStart {
    BeforeRequest,
    DuringRequest,
}

/// How it is known that a statement has the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedLockBasis {
    /// The server listed the lock with its owner.
    ServerListed,
    /// Nobody read the list of locks. What the waiter asked for and the state of the transaction leave nothing else.
    ConcludedFromTransaction,
}

/// How it is known that one participant waited for another.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedWaitBasis {
    /// The server named the blocker of this wait.
    EngineReported,
    /// One held the lock that the other asked for, in the same reading of the locks.
    LockPair,
    /// The server reported these waits itself, as a deadlock that it ended. Nobody had to put them together.
    DeadlockReport,
    /// The server said on which part of an object it waited, and everybody there whose blocker it named waited for the
    /// same one.
    Concluded,
    /// The blocker has a lock that may be in the way, and nobody else in the server's list has one. That makes it likely,
    /// not certain: the list can lack a lock.
    OnlyCandidate,
}

impl DerivedWaitBasis {
    /// Whether the server didn't say it itself. Then the wait proves nothing about a statement.
    pub const fn is_concluded(self) -> bool {
        match self {
            Self::Concluded | Self::OnlyCandidate => true,
            Self::EngineReported | Self::LockPair | Self::DeadlockReport => false,
        }
    }
}

/// Whether a plan from the query history is the one that ran.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DerivedPlanLink {
    /// The plan that was running has the same hash.
    Running,
    /// The query used it at some time. Nothing says that it did then.
    Historical,
}

#[cfg(test)]
mod tests {
    use super::{
        DerivedAttributionStatus::{self, *},
        DerivedOutputCoverage,
    };
    use crate::CheckId;

    #[test]
    fn only_a_participant_that_blocked_or_contributed_had_a_part_in_the_cause() {
        use super::DerivedParticipantRole::*;

        for role in [Affected, Ended, Context] {
            assert!(!role.had_part(), "{role:?}");
        }
        for role in [IntermediateBlocker, HeadBlocker, LastKnownBlocker, Holder, Retainer, Contributor] {
            assert!(role.had_part(), "{role:?}");
        }
    }

    #[test]
    fn competing_prepared_transaction_answers_stay_ambiguous_even_after_a_repeat() {
        use super::PreparedTransaction::{self, OneOfSeveral};

        let named = |name: &str, commit| PreparedTransaction::named(name.into(), [commit, "ROLLBACK PREPARED"]);
        let first = named("one", "COMMIT PREPARED");
        assert_eq!(first.clone().combine(first.clone()), first);
        for other in [named("two", "COMMIT PREPARED"), named("one", "COMMIT")] {
            let conflict = first.clone().combine(other.clone());
            assert_eq!(conflict, OneOfSeveral);
            assert_eq!(conflict.clone().combine(first.clone()), OneOfSeveral);
            assert_eq!(other.combine(conflict), OneOfSeveral);
        }
    }

    #[test]
    fn a_capture_without_a_check_names_the_checks_that_it_waits_for() {
        let limitation = |checks: &[&str]| {
            let checks = checks.iter().map(|name| CheckId::parse(name).unwrap()).collect();
            let coverage = DerivedOutputCoverage::AwaitsCheck { checks };
            assert!(coverage.accepts_count(0));
            assert!(!coverage.accepts_count(1), "nobody looked, so there is nothing to count");
            coverage.limitation().unwrap()
        };
        assert_eq!(limitation(&[]), "No check looks for findings in captures like the selected one yet.");
        assert_eq!(
            limitation(&["compilation-policy", "compile-queue"]),
            "These checks could look for findings in captures like the selected one, but don't read them yet: \
             compilation-policy and compile-queue."
        );
        assert_eq!(DerivedOutputCoverage::Evaluated.limitation(), None);
    }

    /// Saved rows are compared by this order, so a new status needs its place here.
    fn place(status: DerivedAttributionStatus) -> usize {
        match status {
            Unestablished => 0,
            ActorOnly => 1,
            Ring => 2,
            CandidatesOnly => 3,
            Narrowed => 4,
            PartConfirmed => 5,
            StatementConfirmed => 6,
        }
    }

    #[test]
    fn no_statement_is_blamed_in_a_case_that_is_a_ring() {
        use super::AnsweredStatementKind::*;
        let blamed = [Responsible, Supported, SupportedBatch, Possible];
        let others = [InRing, InRingBatch, InLine, Suffered, Current, Previous];
        for kind in blamed {
            assert!(kind.blames() && !kind.in_case(Ring).blames(), "{kind:?}");
            assert!(kind.in_case(CandidatesOnly).blames(), "{kind:?}");
        }
        for kind in others {
            assert!(!kind.blames(), "{kind:?}");
            assert_eq!(kind.in_case(Ring), kind);
        }
    }

    #[test]
    fn each_status_says_more_than_the_one_before() {
        let all = [StatementConfirmed, Narrowed, Ring, Unestablished, PartConfirmed, ActorOnly, CandidatesOnly];
        for one in all {
            for other in all {
                assert_eq!(one.cmp(&other), place(one).cmp(&place(other)), "{one:?} and {other:?}");
            }
        }
    }
}
