use super::fixture::{layout_row, native_row};
use super::{HyperscaleLogComponents, Layout, read_layout};
use crate::reads::DeclaredRecipe as _;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::{Counter, error::SourceRefusal};

#[tokio::test]
async fn exact_supported_layout_requires_positive_same_read_native_profile_and_column_contract() {
    for (field, value) in [
        ("edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("database_edition", Val::Text("GeneralPurpose".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("performance_visibility", Val::Int(0)),
        ("performance_visibility", Val::Null),
        ("supported_columns", Val::Int(9)),
        ("database_id", Val::Int(0)),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&layout_row(), &[(field, value)])])]);
        assert!(read_layout(&mut reader).await.is_err(), "{field}");
        assert_eq!(reader.calls.len(), 1);
        assert!(!reader.calls[0].sql.contains("FROM sys.dm_hs_database_log_rate("));
    }
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row()])]);
    assert_eq!(read_layout(&mut reader).await.unwrap().database_id(), 5);
}
#[test]
fn the_admitted_native_layout_rejects_late_database_and_value_mutations() {
    let layout = Layout::decode(&layout_row()).unwrap();
    let mut database = culprit_model::DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
    database.incarnation = Some("original-database".into());
    let original = layout.component(&native_row(), &database).unwrap();
    assert_eq!(original.current_max_log_rate_bps, Counter::new(9_007_199_254_740_993));
    assert_eq!(original.catchup_rate_bps, Counter::new(0));
    assert!(original.replica_id.is_none());
    for (field, value) in [
        ("database_id", Val::Int(6)),
        ("current_max_log_rate_bps", Val::Null),
        ("catchup_rate_bps", Val::Int(-1)),
        ("last_reported_time_without_offset", Val::Text("2026-11-18T12:00:00Z".into())),
    ] {
        let changed = replace(&native_row(), &[(field, value)]);
        assert!(layout.component(&changed, &database).is_err(), "{field}");
    }
    database.engine = culprit_model::EngineId::from_static("postgres");
    assert!(layout.component(&native_row(), &database).is_err());
}

/// A replica that hides its role could be the primary, so nothing says that it has no such numbers.
#[test]
fn a_replica_names_the_reason_of_the_declaration_and_a_hidden_role_does_not() {
    let refused_in = |tier: &str, role: Val| {
        let changed = [("updateability", role), ("database_edition", Val::Text(tier.into()))];
        let error = Layout::decode(&replace(&layout_row(), &changed)).unwrap_err();
        error.diagnostic().and_then(|diagnostic| diagnostic.refusal.clone())
    };
    let refused = |role| refused_in("Hyperscale", role);
    let words = HyperscaleLogComponents::RECIPE.on_standby.lacks().unwrap();
    assert_eq!(refused(Val::Text("READ_ONLY".into())), Some(SourceRefusal::only_on_primary(words)));
    assert_eq!(refused(Val::Null), None);
    assert_eq!(refused_in("BusinessCritical", Val::Text("READ_ONLY".into())), None, "its primary has none either");
}
