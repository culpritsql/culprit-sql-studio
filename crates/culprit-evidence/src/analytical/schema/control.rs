//! One nonrecursive completion row per verified capture, including explicit successful-empty coverage.
use super::*;
use culprit_protocol::{CollectionStatus, CollectionTarget, connection_control::CollectorConnectionObservation};
use serde_json::{Map, json};

const PUBLICATION_ID: &str = "PublicationId";

/// One row for each publication that arrived. A repeated delivery gives another row with the same content.
pub const PUBLICATIONS: &str = "CulpritPublishedRangesV1";

pub fn publication_id(row: &ProjectedRow) -> Result<&str> {
    row.get(PUBLICATION_ID)
        .and_then(Value::as_str)
        .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "delivery.control.publish.id_exists"))
}

columns! {
    PublishedRange {
        contract_id => "ContractId": required String,
        manifest_sha256 => "ManifestSha256": required String,
        schema_digest => "SchemaDigest": required String,
        recovery_store_id => "RecoveryStoreId": required String,
        receipts_sha256 => "ReceiptsSha256": required String,
        publication_id => PUBLICATION_ID: required String,
        resource_id => "ResourceId": required String,
        resource_kind => "ResourceKind": required String,
        database_selector => "DatabaseSelector": optional String,
        database_identified => "DatabaseIdentified": optional Bool,
        source_id => "SourceId": required String,
        logical_source_id => "LogicalSourceId": required String,
        source_name => "SourceName": required String,
        engine => "Engine": required String,
        range_id => "RangeId": required String,
        range_kind => "RangeKind": required String,
        dataset => "Dataset": optional String,
        source_continuity => "SourceContinuity": required String,
        references_complete => "ReferencesComplete": required Bool,
        reference_coverage => "ReferenceCoverage": required JsonContainer,
        observation_id => "ObservationId": required String,
        outbox_id => "OutboxId": required String,
        owner_epoch => "OwnerEpoch": required Long,
        capture_sequence => "CaptureSequence": required Long,
        collected_from => "CollectedFrom": required Timestamp,
        collected_until => "CollectedUntil": required Timestamp,
        interval_id => "IntervalId": optional String,
        interval_from => "IntervalFrom": optional Timestamp,
        interval_until => "IntervalUntil": optional Timestamp,
        observed_at => "ObservedAt": optional Timestamp,
        observed_from => "ObservedFrom": optional Timestamp,
        observed_until => "ObservedUntil": optional Timestamp,
        source_description => "SourceDescription": required JsonContainer,
        investigation_context => "InvestigationContext": optional JsonContainer,
        source_queries => "SourceQueries": required Long,
        read_metrics => "ReadMetrics": optional JsonContainer,
        batches => "Batches": required JsonContainer,
        delivered_rows => "DeliveredRows": required Long,
        connection_alias => "ConnectionAlias": optional String,
        database_name => "DatabaseName": optional String,
        environment => "Environment": optional String,
        judged_source_id => "JudgedSourceId": optional String,
        judged_read_until => "JudgedReadUntil": optional Timestamp,
        output_coverage => "OutputCoverage": optional JsonContainer,
        analysis_id => "AnalysisId": optional String,
        recorded_at => "RecordedAt": optional Timestamp,
        analyzer => "Analyzer": optional JsonContainer,
        rules_version => "RulesVersion": optional String,
        conclusive_checks => "ConclusiveChecks": optional JsonContainer,
    }
}

pub fn published_ranges() -> Result<LogicalSchema> {
    LogicalSchema::new(PUBLICATIONS, PublishedRange::FIELDS.iter().copied())
}

columns! {
    Connection {
        connection_id => "ConnectionId": required String,
        route_revision => "RouteRevision": required String,
        connection_name => "ConnectionName": required String,
        purpose => "Purpose": required String,
        original_attempt => "OriginalAttempt": required JsonContainer,
        original_state => "OriginalState": required String,
        original_status => "OriginalStatus": optional String,
        original_stop => "OriginalStop": optional String,
        original_evidence => "OriginalEvidence": required String,
        source_work => "SourceWork": required String,
        collector_outcome => "CollectorOutcome": required JsonContainer,
        collector_started_at => "CollectorStartedAt": required Timestamp,
        collector_finished_at => "CollectorFinishedAt": required Timestamp,
        collector_elapsed_ms => "CollectorElapsedMs": optional Real,
        connection_outcome => "ConnectionOutcome": required String,
        ordered_collector_clocks => "OrderedCollectorClocks": required Bool,
        connection_phases => "ConnectionPhases": optional JsonContainer,
        original_source_queries => "OriginalSourceQueries": optional Long,
        native_target_link => "NativeTargetLink": optional JsonContainer,
        details => "Details": required JsonContainer,
    }
}

impl Connection {
    pub fn project(
        row: &CollectorConnectionObservation,
        target: &CollectionTarget,
        output: &mut ProjectedRow,
    ) -> Result<()> {
        let CollectionTarget::ConfiguredConnection(connection) = target else {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.connection_target"));
        };
        let (status, stop) = match &row.original_status {
            Some(CollectionStatus::Complete) => (json!("complete"), Value::Null),
            Some(CollectionStatus::Incomplete(stop)) => (json!("incomplete"), cell(stop)?),
            None => (Value::Null, Value::Null),
        };
        Self {
            connection_id: cell(&connection.id)?,
            route_revision: cell(&connection.route_revision)?,
            connection_name: cell(&connection.name)?,
            purpose: cell(&row.purpose)?,
            original_attempt: cell(&row.original)?,
            original_state: cell(&row.original_state)?,
            original_status: status,
            original_stop: stop,
            original_evidence: cell(&row.original_evidence)?,
            source_work: cell(&row.source_work)?,
            collector_outcome: cell(&row.collector_outcome)?,
            collector_started_at: cell(&row.collector_started_at)?,
            collector_finished_at: cell(&row.collector_finished_at)?,
            collector_elapsed_ms: cell(&row.collector_elapsed_ms)?,
            connection_outcome: cell(&row.connection_outcome())?,
            ordered_collector_clocks: cell(&row.ordered_collector_clocks())?,
            connection_phases: cell(&row.connections)?,
            original_source_queries: cell(&row.original_source_queries)?,
            native_target_link: cell(&row.native)?,
            details: cell(row)?,
        }
        .append_to(output)
    }

    pub fn decode(values: &Map<String, Value>) -> Result<CollectorConnectionObservation> {
        Self::read(values).details.decode()
    }
}

/// Collector observations of configured-route attempts are independent of database health.
pub fn connections(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritCollectorConnectionsV1", common.iter().chain(Connection::FIELDS).copied())
}
