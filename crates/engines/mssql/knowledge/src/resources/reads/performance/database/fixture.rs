use crate::row::{NativeRow, Val, replace};

pub fn authority(at: &str) -> NativeRow {
    replace(&crate::activity::reads::held::database_context::fixture::row(3), &[("observed_at", Val::Text(at.into()))])
}

pub fn frame(name: &str) -> NativeRow {
    let row = replace(
        &crate::resources::reads::performance::fixture::performance_row(),
        &[
            ("counter_observed_at", Val::Text("2020-01-01T06:00:00.5000000Z".into())),
            ("native_object", Val::Text("SQLServer:Databases".into())),
            ("native_name", Val::Text(name.into())),
            ("native_instance", Val::Text("shop".into())),
        ],
    );
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("selected_database_id", Val::Int(7)),
        ("selected_database", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("catalog_visible", Val::Int(1)),
        ("catalog_matches", Val::Int(1)),
        ("database_created", Val::Text("2019-01-01T04:00:00.3066667".into())),
        ("database_guid", Val::Text("native-database-guid".into())),
        ("recovery_fork_guid", Val::Text("native-recovery-fork".into())),
        ("database_file_guid", Val::Text("native-file-guid".into())),
    ]);
    NativeRow::of(&fields)
}

pub fn frames() -> Vec<NativeRow> {
    ["Log Bytes Flushed/sec", "Log Flushes/sec", "Log Flush Wait Time"].map(frame).to_vec()
}

/// The same from the database that the other recordings are about.
pub fn recorded() -> Vec<NativeRow> {
    use crate::backup_history::fixture::{DATABASE, FILE, FORK};
    let here = [
        ("database_guid", Val::Text(DATABASE.into())),
        ("recovery_fork_guid", Val::Text(FORK.into())),
        ("database_file_guid", Val::Text(FILE.into())),
    ];
    frames().iter().map(|row| replace(row, &here)).collect()
}
