//! Native persisted configuration is informational and keeps every partition as its own observed row.
use culprit_model::{
    Error, ErrorCode, Result, SourceOutcome, SourceState, format, i18n, key, locate_error, message, t,
};
use culprit_protocol::{CollectionStop, captured_snapshot::CapturedSnapshotRead};

use super::MssqlIndexConfiguration;
use crate::{
    catalog::{MssqlCatalogAvailability, interpretation::CatalogOriginal},
    facts::snapshot::OwnSource,
};
use culprit_mssql_portable::capture::MssqlDataset;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.index_configuration.title"));

pub const MAX_ENTRIES: usize = 64;
pub const MAX_PARTITIONS: usize = 16;

pub use culprit_mssql_portable::reports::catalog::{
    IndexConfigurationEntry, IndexConfigurationField, PartitionConfigurationEntry,
};

pub type IndexConfigurationReport = culprit_mssql_portable::reports::catalog::IndexConfigurationReport<
    culprit_protocol::DatasetFields<MssqlDataset>,
    culprit_protocol::NativeReadContext,
>;

pub fn unavailable(reason: &i18n::Message) -> IndexConfigurationReport {
    IndexConfigurationReport {
        dataset: None,
        context: None,
        native_rows: None,
        title: REPORT_TITLE.display(),
        summary: reason.render(),
        qualification: t!("view.index_configuration.qualification"),
        source_state: Some(SourceState::Unavailable),
        source_reason: Some(reason.clone().into()),
        read_complete: Some(false),
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        entries: vec![],
        limitations: vec![t!("view.index_configuration.limit.original")],
    }
}

pub(in crate::catalog) fn render(
    dataset: culprit_protocol::DatasetFields<MssqlDataset>,
    configurations: &[(&MssqlIndexConfiguration, Option<&str>)],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
) -> Result<IndexConfigurationReport> {
    let mut entries = Vec::new();
    for (configuration, reference) in configurations.iter().take(MAX_ENTRIES) {
        entries.push(entry(configuration, *reference)?);
    }
    let mut limitations = vec![
        t!("view.index_configuration.limit.identity"),
        t!("view.index_configuration.limit.time"),
        t!("view.index_configuration.limit.scope"),
    ];
    if source.is_none() {
        limitations.push(t!("view.table_catalog.unknown_source"));
    }
    if source.is_some_and(|source| source.state == SourceState::Partial) || read_complete == Some(false) {
        limitations.push(t!("view.index_configuration.partial"));
    }
    if entries.len() < configurations.len() {
        limitations.push(t!(
            "view.index_configuration.presentation_limited",
            shown = entries.len(),
            total = configurations.len()
        ));
    }
    if read_complete.is_none() {
        limitations.push(t!("view.index_configuration.limit.original"));
    }
    Ok(IndexConfigurationReport {
        dataset: Some(dataset),
        context: None,
        native_rows: None,
        title: REPORT_TITLE.display(),
        summary: if source
            .is_some_and(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable))
        {
            t!("view.index_configuration.unavailable")
        } else {
            t!("view.index_configuration.summary", count = configurations.len())
        },
        qualification: t!("view.index_configuration.qualification"),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        read_complete,
        observed_rows: configurations.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited: entries.len() < configurations.len(),
        entries,
        limitations,
    })
}

pub fn entry(configuration: &MssqlIndexConfiguration, reference: Option<&str>) -> Result<IndexConfigurationEntry> {
    if !configuration.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut fields = Vec::new();
    if let Some(options) = &configuration.options {
        fields.push(field(
            key!("view.index_configuration.field.fill_factor"),
            options.fill_factor_availability,
            options.fill_factor.map(|value| {
                if value == 0 {
                    t!("view.index_configuration.native_default")
                } else {
                    format::digits(value.to_string())
                }
            }),
        ));
        for (key, state, value) in [
            (key!("view.index_configuration.field.padded"), options.padded_availability, options.padded),
            (
                key!("view.index_configuration.field.ignore_duplicate_key"),
                options.ignore_duplicate_key_availability,
                options.ignore_duplicate_key,
            ),
            (
                key!("view.index_configuration.field.allow_row_locks"),
                options.allow_row_locks_availability,
                options.allow_row_locks,
            ),
            (
                key!("view.index_configuration.field.allow_page_locks"),
                options.allow_page_locks_availability,
                options.allow_page_locks,
            ),
        ] {
            fields.push(field(key, state, value.map(bit)));
        }
    }
    let mut limitations = vec![t!("view.index_configuration.limit.configuration")];
    if matches!(configuration.type_code, 5 | 6) {
        limitations.push(t!("view.index_configuration.limit.columnstore"));
    }
    if configuration.partitions.is_empty() {
        limitations.push(t!("view.index_configuration.limit.no_partitions"));
    }
    if !configuration.partitions_complete {
        limitations.push(t!("view.index_configuration.limit.partitions"));
    }
    if configuration.partitions.len() > MAX_PARTITIONS {
        limitations.push(t!(
            "view.index_configuration.partition_presentation_limited",
            shown = MAX_PARTITIONS,
            total = configuration.partitions.len()
        ));
    }
    Ok(IndexConfigurationEntry {
        observation_key: reference.map(str::to_owned),
        parent_kind: configuration.parent_kind,
        parent_object: configuration.parent_object.clone(),
        parent_schema: configuration.parent_schema.clone(),
        parent_name: configuration.parent_name.clone(),
        parent_modified_without_offset: configuration.parent_modified_without_offset.clone(),
        index_id: configuration.index_id,
        index_name: configuration.name.clone(),
        type_code: configuration.type_code,
        fields,
        partition_identity_availability: configuration.partition_identity_availability,
        partitions_complete: configuration.partitions_complete,
        retained_partitions: configuration.partitions.len() as u32,
        presented_partitions: configuration.partitions.len().min(MAX_PARTITIONS) as u32,
        partitions_limited: configuration.partitions.len() > MAX_PARTITIONS,
        partitions: configuration
            .partitions
            .iter()
            .take(MAX_PARTITIONS)
            .map(|partition| PartitionConfigurationEntry {
                partition_id: partition.partition_id.clone(),
                partition_number: partition.partition_number,
                hobt_id: partition.hobt_id.clone(),
                fields: vec![
                    field(
                        key!("view.index_configuration.field.data_compression"),
                        configuration.data_compression_availability,
                        partition.data_compression.map(|value| {
                            t!(
                                "view.index_configuration.compression",
                                state = match value {
                                    0 => "none",
                                    1 => "row",
                                    2 => "page",
                                    3 => "columnstore",
                                    4 => "archive",
                                    _ => "unknown",
                                },
                                code = format::digits(value.to_string())
                            )
                        }),
                    ),
                    field(
                        key!("view.index_configuration.field.data_compression_description"),
                        configuration.data_compression_description_availability,
                        partition.data_compression_description.clone(),
                    ),
                    field(
                        key!("view.index_configuration.field.xml_compression"),
                        configuration.xml_compression_availability,
                        partition.xml_compression.map(bit),
                    ),
                    field(
                        key!("view.index_configuration.field.xml_compression_description"),
                        configuration.xml_compression_description_availability,
                        partition.xml_compression_description.clone(),
                    ),
                ],
            })
            .collect(),
        limitations,
    })
}

fn bit(value: bool) -> String {
    t!("view.index_configuration.native_bit", value = if value { "true" } else { "false" })
}

fn field(key: &str, availability: MssqlCatalogAvailability, value: Option<String>) -> IndexConfigurationField {
    let text = match availability {
        MssqlCatalogAvailability::Available => value.unwrap_or_else(|| t!("view.index_configuration.native_null")),
        _ => t!(
            "view.index_configuration.availability",
            state = match availability {
                MssqlCatalogAvailability::Unsupported => "unsupported",
                MssqlCatalogAvailability::PermissionDenied => "denied",
                _ => "unknown",
            }
        ),
    };
    IndexConfigurationField { key: key.into(), label: i18n::t(key, &[]), text, availability }
}

pub(in crate::catalog) fn apply_missing_configurations(
    mut source: SourceOutcome,
    configurations: usize,
    missing: usize,
) -> SourceOutcome {
    if missing > 0 {
        source.state = if configurations == 0 { SourceState::Unavailable } else { SourceState::Partial };
        source.reason = Some(message!("view.index_configuration.not_retained").into());
    }
    source
}

pub fn explain_capture<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<IndexConfigurationReport> {
    CatalogOriginal::from_capture(read, CAPTURE)?.configurations()
}

pub const CAPTURE: crate::catalog::interpretation::CatalogSource<'static> =
    crate::catalog::interpretation::CatalogSource::Capture { partial: partial_message, error: source_error_message };

fn partial_message() -> i18n::Message {
    message!("view.index_configuration.partial")
}

fn source_error_message(code: ErrorCode) -> i18n::Message {
    message!(
        "view.index_configuration.source_error",
        reason = i18n::MessageValue::keyword(match code {
            ErrorCode::PermissionDenied => "permission",
            ErrorCode::Unsupported => "unsupported",
            _ => "read",
        })
    )
}

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::SourceId;
    use serde_json::json;

    #[test]
    fn missing_configurations_downgrade_state_and_map_source_errors() {
        let base = SourceOutcome {
            source: SourceId::parse(crate::read_sources::catalog::INDEXES.id).unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        assert_eq!(apply_missing_configurations(base.clone(), 2, 0).state, SourceState::Collected);
        let partial = apply_missing_configurations(base.clone(), 2, 1);
        assert_eq!(partial.state, SourceState::Partial);
        assert_eq!(partial.reason.as_ref().unwrap().source(), Some(&message!("view.index_configuration.not_retained")));
        assert_eq!(partial.reason_text(), Some(t!("view.index_configuration.not_retained").as_str()));
        let unavailable = apply_missing_configurations(base, 0, 1);
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.index_configuration.not_retained").as_str()));

        assert_eq!(partial_message(), message!("view.index_configuration.partial"));
        assert_eq!(
            source_error_message(ErrorCode::PermissionDenied),
            message!("view.index_configuration.source_error", reason = i18n::MessageValue::keyword("permission"))
        );
        assert_eq!(
            source_error_message(ErrorCode::Unsupported),
            message!("view.index_configuration.source_error", reason = i18n::MessageValue::keyword("unsupported"))
        );
        assert_eq!(
            source_error_message(ErrorCode::QueryFailed),
            message!("view.index_configuration.source_error", reason = i18n::MessageValue::keyword("read"))
        );
    }

    fn configuration() -> MssqlIndexConfiguration {
        serde_json::from_value(json!({
        "parent_kind":"table","parent_object":{"database_id":5,"object_id":100,"created_without_offset":"2026-11-10T07:00:00.123"},
        "parent_schema":"dbo","parent_name":"Orders","parent_modified_without_offset":"2026-11-10T07:01:00.123",
        "index_id":2,"name":"ix_orders","type_code":2,
        "options":{"fill_factor_availability":"available","fill_factor":0,"padded_availability":"available","padded":false,
            "ignore_duplicate_key_availability":"available","ignore_duplicate_key":false,"allow_row_locks_availability":"available","allow_row_locks":true,"allow_page_locks_availability":"available","allow_page_locks":true},
        "partition_identity_availability":"available","data_compression_availability":"available","data_compression_description_availability":"available",
        "xml_compression_availability":"unsupported","xml_compression_description_availability":"unsupported","partitions_complete":true,
        "partitions":[
            {"object_id":100,"index_id":2,"partition_id":"9007199254740993","partition_number":1,"hobt_id":"9007199254740995","data_compression":1,"data_compression_description":"ROW","xml_compression":null,"xml_compression_description":null},
            {"object_id":100,"index_id":2,"partition_id":"9007199254740994","partition_number":2,"hobt_id":"9007199254740996","data_compression":2,"data_compression_description":"PAGE","xml_compression":null,"xml_compression_description":null}
        ]
    })).unwrap()
    }

    #[test]
    fn native_values_and_mixed_partitions_keep_their_own_state_and_offset_free_time() {
        let configuration = configuration();
        let report = entry(&configuration, Some("original")).unwrap();
        assert_eq!(report.fields[0].text, t!("view.index_configuration.native_default"));
        assert_eq!(report.parent_object.created_without_offset, "2026-11-10T07:00:00.123");
        assert_eq!(report.partitions[0].partition_id, "9007199254740993");
        assert_ne!(report.partitions[0].fields[0].text, report.partitions[1].fields[0].text);
        assert_eq!(report.partitions[0].fields[3].availability, MssqlCatalogAvailability::Unsupported);
        assert!(report.limitations.contains(&t!("view.index_configuration.limit.configuration")));
    }

    #[test]
    fn known_null_denied_and_future_native_values_are_not_repaired_or_graded() {
        let mut native = configuration();
        native.options.as_mut().unwrap().fill_factor = None;
        native.partitions[0].data_compression = Some(255);
        native.partitions[0].data_compression_description = Some("FUTURE".into());
        let report = entry(&native, None).unwrap();
        assert_eq!(report.fields[0].text, t!("view.index_configuration.native_null"));
        assert!(report.partitions[0].fields[0].text.contains("255"));
        assert_eq!(report.partitions[0].fields[1].text, "FUTURE");
        native.options.as_mut().unwrap().fill_factor_availability = MssqlCatalogAvailability::PermissionDenied;
        let denied = entry(&native, None).unwrap();
        assert_eq!(denied.fields[0].availability, MssqlCatalogAvailability::PermissionDenied);
        assert_eq!(denied.fields[0].text, t!("view.index_configuration.availability", state = "denied"));
        assert_eq!(denied.fields[3].availability, MssqlCatalogAvailability::Available);
    }
}
