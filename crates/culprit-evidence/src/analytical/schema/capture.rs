//! Verified batch, capture and original record dimensions shared across streams.
use super::*;

columns! {
    BatchRow {
        contract_id => "ContractId": required String,
        manifest_sha256 => "ManifestSha256": required String,
        schema_digest => "SchemaDigest": required String,
        resource_id => "ResourceId": required String,
        resource_kind => "ResourceKind": required String,
        source_id => "SourceId": required String,
        logical_source_id => "LogicalSourceId": required String,
        source_name => "SourceName": required String,
        engine => "Engine": required String,
        range_id => "RangeId": required String,
        range_kind => "RangeKind": required String,
        focus_key => "FocusKey": optional String,
        diagnostic_context => "DiagnosticContext": optional JsonContainer,
        investigation_context => "InvestigationContext": optional JsonContainer,
        dataset => "Dataset": optional String,
        source_continuity => "SourceContinuity": required String,
        payload_object => "PayloadObject": required String,
        native_payload_digest => "NativePayloadDigest": required String,
        row_ordinal => "RowOrdinal": required Long,
        batch_id => "BatchId": required String,
        record_id => "RecordId": optional String,
        references_complete => "ReferencesComplete": required Bool,
        observation_id => "ObservationId": required String,
        outbox_id => "OutboxId": required String,
        owner_epoch => "OwnerEpoch": required Long,
        capture_sequence => "CaptureSequence": required Long,
        representation_version => "RepresentationVersion": required Long,
        format_version => "FormatVersion": required Long,
        collected_from => "CollectedFrom": required Timestamp,
        collected_until => "CollectedUntil": required Timestamp,
        interval_id => "IntervalId": optional String,
        interval_from => "IntervalFrom": optional Timestamp,
        interval_until => "IntervalUntil": optional Timestamp,
        observed_at => "ObservedAt": optional Timestamp,
        observed_from => "ObservedFrom": optional Timestamp,
        observed_until => "ObservedUntil": optional Timestamp,
    }
}

columns! {
    DefinitionInventory {
        definition_payloads => "DefinitionPayloads": required JsonContainer,
    }
}
