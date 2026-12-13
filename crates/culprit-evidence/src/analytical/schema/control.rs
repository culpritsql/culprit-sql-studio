//! One nonrecursive completion row per verified capture, including explicit successful-empty coverage.
use super::*;

const PUBLICATION_ID: &str = "PublicationId";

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
    }
}

pub fn published_ranges() -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritPublishedRangesV1", PublishedRange::FIELDS.iter().copied())
}

columns! {
    Connection {
        connection_id => "ConnectionId": required String,
        route_revision => "RouteRevision": required String,
        connection_name => "ConnectionName": required String,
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

/// Collector observations of configured-route attempts are independent of database health.
pub fn connections(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritCollectorConnectionsV1", common.iter().chain(Connection::FIELDS).copied())
}
