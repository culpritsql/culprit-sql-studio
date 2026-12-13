use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TelemetryStream {
    QueryRuntime,
    QueryWaits,
    QueryDefinitions,
    PlanDefinitions,
    ResourceSamples,
    ActivityObservations,
    DiagnosticCheckpoints,
    DeadlockEvents,
    OperationalSamples,
    WaitCounterSamples,
    ReplicationSamples,
    SettingObservations,
    TuningObservations,
    ObjectDefinitions,
    DerivedIncidents,
    DerivedFindings,
    DerivedChanges,
    CollectorConnections,
}

impl TelemetryStream {
    /// Checkpoints travel through exact private recovery; warehouse publication contains analytical records.
    pub fn delivery_required(self) -> bool {
        self != Self::DiagnosticCheckpoints
    }

    pub const ALL: [Self; 18] = [
        Self::QueryRuntime,
        Self::QueryWaits,
        Self::QueryDefinitions,
        Self::PlanDefinitions,
        Self::ResourceSamples,
        Self::ActivityObservations,
        Self::DiagnosticCheckpoints,
        Self::DeadlockEvents,
        Self::OperationalSamples,
        Self::WaitCounterSamples,
        Self::ReplicationSamples,
        Self::SettingObservations,
        Self::TuningObservations,
        Self::ObjectDefinitions,
        Self::DerivedIncidents,
        Self::DerivedFindings,
        Self::DerivedChanges,
        Self::CollectorConnections,
    ];

    pub fn file_name(self) -> &'static str {
        match self {
            Self::QueryRuntime => "runtime.ndjson",
            Self::QueryWaits => "waits.ndjson",
            Self::QueryDefinitions => "queries.ndjson",
            Self::PlanDefinitions => "plans.ndjson",
            Self::ResourceSamples => "resources.ndjson",
            Self::ActivityObservations => "activity.ndjson",
            Self::DiagnosticCheckpoints => "diagnostic-state.ndjson",
            Self::DeadlockEvents => "deadlocks.ndjson",
            Self::OperationalSamples => "operations.ndjson",
            Self::WaitCounterSamples => "wait-counters.ndjson",
            Self::ReplicationSamples => "replication.ndjson",
            Self::SettingObservations => "settings.ndjson",
            Self::TuningObservations => "tuning.ndjson",
            Self::ObjectDefinitions => "objects.ndjson",
            Self::DerivedIncidents => "derived-incidents.ndjson",
            Self::DerivedFindings => "derived-findings.ndjson",
            Self::DerivedChanges => "derived-changes.ndjson",
            Self::CollectorConnections => "collector-connections.ndjson",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TelemetrySemantics {
    Interval,
    Sample,
    /// Native events need a source position; polling samples cannot establish event completeness.
    Event,
    /// Running totals require reset/epoch evidence before calculating a delta.
    CumulativeCounter,
    Definition,
    Checkpoint,
    /// Collector control observation; no native database availability, execution or counter semantics.
    Control,
    /// Persisted interpretation of exact original inputs, separate from native events or samples.
    Derived,
}
impl TelemetryStream {
    pub fn semantics(self) -> TelemetrySemantics {
        match self {
            Self::QueryRuntime | Self::QueryWaits => TelemetrySemantics::Interval,
            Self::ResourceSamples => TelemetrySemantics::Sample,
            Self::QueryDefinitions | Self::PlanDefinitions | Self::ObjectDefinitions => TelemetrySemantics::Definition,
            Self::ActivityObservations => TelemetrySemantics::Sample,
            Self::DeadlockEvents => TelemetrySemantics::Event,
            Self::DiagnosticCheckpoints => TelemetrySemantics::Checkpoint,
            Self::OperationalSamples => TelemetrySemantics::Sample,
            Self::WaitCounterSamples => TelemetrySemantics::CumulativeCounter,
            Self::ReplicationSamples => TelemetrySemantics::Sample,
            Self::SettingObservations => TelemetrySemantics::Sample,
            Self::TuningObservations => TelemetrySemantics::Sample,
            Self::DerivedIncidents | Self::DerivedFindings | Self::DerivedChanges => TelemetrySemantics::Derived,
            Self::CollectorConnections => TelemetrySemantics::Control,
        }
    }
}
