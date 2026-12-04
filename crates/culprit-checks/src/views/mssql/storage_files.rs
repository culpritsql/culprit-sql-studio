use crate::views::storage::{boolean, field, number};
use culprit_core::{FileScope, StorageEntry, telemetry::StorageFileSizeBasis};
use culprit_model::{format, t};

pub(crate) fn database_file_entry(row: &culprit_core::Observation) -> Option<StorageEntry> {
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlDatabaseFile(file),
    )) = &row.body
    else {
        return None;
    };
    let fields = vec![
        field("observed_at", t!("view.storage.field.observed_at"), Some(file.observed_at.clone())),
        field("file_id", t!("view.storage.field.file_id"), Some(file.file_id.clone())),
        field("native_type", t!("view.storage.field.native_type"), Some(file.native_type.clone())),
        field("native_state", t!("view.storage.field.native_state"), Some(file.native_state.clone())),
        field("type_description", t!("view.storage.field.type_description"), file.type_description.clone()),
        field("state_description", t!("view.storage.field.state_description"), file.state_description.clone()),
        number("size_pages", t!("view.storage.field.size_pages"), &Some(file.size_pages.clone())),
        field(
            "page_size_bytes",
            t!("view.storage.field.page_size_bytes"),
            Some(format::digits(file.page_size_bytes.to_string())),
        ),
        number("used_pages", t!("view.storage.field.used_pages"), &file.used_pages),
        field("maximum_size_pages", t!("view.storage.field.maximum_size_pages"), Some(file.maximum_size_pages.clone())),
        field("growth", t!("view.storage.field.growth"), Some(file.growth.clone())),
        boolean("growth_is_percent", t!("view.storage.field.growth_is_percent"), file.growth_is_percent),
        boolean("is_read_only", t!("view.storage.field.is_read_only"), file.is_read_only),
        boolean("filegroup_read_only", t!("view.storage.field.filegroup_read_only"), file.filegroup_read_only),
        boolean("is_sparse", t!("view.storage.field.is_sparse"), file.is_sparse),
        boolean("database_is_snapshot", t!("view.storage.field.database_is_snapshot"), file.database_is_snapshot),
    ];
    Some(StorageEntry {
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        scope: FileScope::Database,
        title: file.logical_name.clone(),
        explanation: basis(file.size_basis),
        fields,
    })
}

fn basis(basis: StorageFileSizeBasis) -> String {
    match basis {
        StorageFileSizeBasis::Allocated => t!("view.storage.basis.allocated"),
        StorageFileSizeBasis::ContainerUsed => t!("view.storage.basis.container"),
        StorageFileSizeBasis::SnapshotMaximum => t!("view.storage.basis.snapshot"),
        StorageFileSizeBasis::Unknown => t!("view.storage.basis.unknown"),
    }
}
