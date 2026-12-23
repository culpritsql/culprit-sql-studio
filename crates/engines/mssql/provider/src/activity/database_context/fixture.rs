//! Native database authority rows shared by the read-only member and source ownership fixtures.
use crate::{
    activity::fixture_metadata::metadata,
    resources::test_support::replace,
    value::{Rec, Val},
};

pub(crate) fn row(edition: i64) -> Rec {
    let base = metadata(42);
    let mut values = base.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    values.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(crate::read::text(&base, "database_name").unwrap())),
        ("database_created_without_offset", Val::Text("2019-01-01T04:00:00.3066667".into())),
        ("database_file_guid", Val::Text("native-file-guid".into())),
        ("database_file_create_lsn", Val::Text("0".into())),
        ("database_guid", if edition == 5 { Val::Null } else { Val::Text("native-database-guid".into()) }),
        ("recovery_fork_guid", if edition == 5 { Val::Null } else { Val::Text("native-recovery-fork".into()) }),
    ]);
    values.extend(epoch_fields(edition == 5));
    let major = if edition == 5 { 12 } else { 16 };
    let version = Val::Text(if edition == 5 { "12.0.2000.8" } else { "16.0.1234.5" }.into());
    let own = [("edition", Val::Int(edition)), ("major", Val::Int(major)), ("server_version", version)];
    replace(&replace(&Rec::of(&values), &own), &[("session_id", Val::Null)])
}

pub(crate) fn epoch_fields(visible: bool) -> Vec<(&'static str, Val)> {
    vec![
        ("local_process_id", if visible { Val::Int(11) } else { Val::Null }),
        ("local_started_ticks", if visible { Val::Int(100) } else { Val::Null }),
        ("local_now_ticks", if visible { Val::Int(1000) } else { Val::Null }),
        ("local_started_without_offset", if visible { Val::Text("2020-01-01T04:00:00".into()) } else { Val::Null }),
        ("local_epoch_visible", Val::Bool(visible)),
    ]
}
