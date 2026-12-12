//! Native persisted configuration is informational and keeps every partition as its own observed row.
use culprit_model::{
    Error, ErrorCode, Result, SourceOutcome, SourceState, format, i18n, key, locate_error, message, t,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MssqlIndexConfiguration, MssqlIndexParentKind};
use crate::catalog::MssqlCatalogAvailability;

pub const MAX_ENTRIES: usize = 64;
pub const MAX_PARTITIONS: usize = 16;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexConfigurationField {
    pub key: String,
    pub label: String,
    pub text: String,
    pub availability: MssqlCatalogAvailability,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PartitionConfigurationEntry {
    pub partition_id: String,
    pub partition_number: u32,
    pub hobt_id: String,
    pub fields: Vec<IndexConfigurationField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexConfigurationEntry {
    pub observation_key: Option<String>,
    pub parent_kind: MssqlIndexParentKind,
    pub parent_object: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_name: String,
    pub parent_modified_without_offset: String,
    pub index_id: u32,
    pub index_name: Option<String>,
    pub type_code: u32,
    pub fields: Vec<IndexConfigurationField>,
    pub partition_identity_availability: MssqlCatalogAvailability,
    pub partitions_complete: bool,
    pub retained_partitions: u32,
    pub presented_partitions: u32,
    pub partitions_limited: bool,
    pub partitions: Vec<PartitionConfigurationEntry>,
    pub limitations: Vec<String>,
}

/// Pure rendered presentation before attaching the Core snapshot-dataset carrier.
#[derive(Clone, Debug)]
pub struct IndexConfigurationPresentation {
    pub title: String,
    pub summary: String,
    pub qualification: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub read_complete: Option<bool>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub entries: Vec<IndexConfigurationEntry>,
    pub limitations: Vec<String>,
}

pub fn unavailable_presentation(reason: &i18n::Message) -> IndexConfigurationPresentation {
    IndexConfigurationPresentation {
        title: t!("view.index_configuration.title"),
        summary: reason.render(),
        qualification: t!("view.index_configuration.qualification"),
        source_state: Some(SourceState::Unavailable),
        source_reason: Some(reason.render()),
        read_complete: Some(false),
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        entries: vec![],
        limitations: vec![t!("view.index_configuration.limit.original")],
    }
}

pub fn render(
    configurations: &[(&MssqlIndexConfiguration, Option<&str>)],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
) -> Result<IndexConfigurationPresentation> {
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
    Ok(IndexConfigurationPresentation {
        title: t!("view.index_configuration.title"),
        summary: if source
            .is_some_and(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable))
        {
            t!("view.index_configuration.unavailable")
        } else {
            t!("view.index_configuration.summary", count = configurations.len())
        },
        qualification: t!("view.index_configuration.qualification"),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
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

pub fn apply_missing_configurations(source: &SourceOutcome, configurations: usize, missing: usize) -> SourceOutcome {
    let mut source = source.clone();
    if missing > 0 {
        source.state = if configurations == 0 { SourceState::Unavailable } else { SourceState::Partial };
        source.reason = Some(t!("view.index_configuration.not_retained").into());
    }
    source
}

pub fn partial_message() -> i18n::Message {
    message!("view.index_configuration.partial")
}

pub fn source_error_message(code: ErrorCode) -> i18n::Message {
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

    #[test]
    fn missing_configurations_downgrade_state_and_map_source_errors() {
        let base = SourceOutcome {
            source: SourceId::parse(crate::read_sources::catalog::INDEXES.id).unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        assert_eq!(apply_missing_configurations(&base, 2, 0).state, SourceState::Collected);
        let partial = apply_missing_configurations(&base, 2, 1);
        assert_eq!(partial.state, SourceState::Partial);
        assert_eq!(partial.reason_text(), Some(t!("view.index_configuration.not_retained").as_str()));
        let unavailable = apply_missing_configurations(&base, 0, 1);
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
}
