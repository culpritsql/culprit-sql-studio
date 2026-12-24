//! Canonical row and current-head policies are identical across warehouse query dialects.
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::TelemetryStream;
#[derive(Clone, Copy)]
pub enum CurrentScope {
    Activity,
    NativeSource,
}
pub struct StreamSemantics {
    pub latest_revision: bool,
    pub current: Option<CurrentScope>,
}
pub fn stream_semantics(stream: TelemetryStream) -> Result<StreamSemantics> {
    use TelemetryStream::*;
    let (latest_revision, current) = match stream {
        ActivityObservations => (false, Some(CurrentScope::Activity)),
        OperationalSamples | WaitCounterSamples | ReplicationSamples | SettingObservations | TuningObservations
        | ObjectDefinitions => (false, Some(CurrentScope::NativeSource)),
        QueryRuntime | QueryWaits | QueryDefinitions | PlanDefinitions | ResourceSamples | DeadlockEvents => {
            (true, None)
        }
        // Original lifecycle and enrichment are retained in each row. No native current-head or recovery
        // verdict is inferred by a warehouse query; exact analysis/entity identities remain append-only.
        DerivedIncidents | DerivedFindings | DerivedChanges | CollectorConnections => (false, None),
        DiagnosticCheckpoints => return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
    };
    Ok(StreamSemantics { latest_revision, current })
}

/// Namespace views reuse exact publication/membership policy. The caller selects the resource: derived outputs carry
/// it, and the Query Store views find it by its label.
#[derive(Clone, Copy)]
pub enum EligibilityScope {
    Resource,
    Namespace,
}
impl EligibilityScope {
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Resource => "",
            Self::Namespace => "Namespace",
        }
    }
}
pub const NAMESPACE_QUERY_STREAMS: [TelemetryStream; 3] =
    [TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges];
