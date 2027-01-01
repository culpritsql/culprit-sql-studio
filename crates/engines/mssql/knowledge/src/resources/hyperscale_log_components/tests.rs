use crate::resources::hyperscale_log_components::{
    ComponentPoint, ComponentRead, HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent,
    MAX_HYPERSCALE_LOG_COMPONENT_ROWS,
};
use culprit_model::{Counter, DatabaseIdentity, EngineId, EngineOwners, StateSourceCoverage, UnplacedAnswer};
use culprit_protocol::{NativeReadContext, SourcePartition};

fn point() -> HyperscaleLogComponent {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap()
}

fn context(incarnation: &str) -> NativeReadContext {
    let mut database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
    database.incarnation = Some(incarnation.into());
    NativeReadContext {
        target: database.into(),
        partition: SourcePartition::Target,
        database_writable: None,
        observed_from: "2026-11-18T12:00:00Z".into(),
        observed_until: "2026-11-18T12:00:01Z".into(),
    }
}

#[test]
fn hyperscale_log_component_declares_mssql_fixed_owner() {
    assert_eq!(<HyperscaleLogComponent as EngineOwners<EngineId>>::FIXED_OWNER, Some(crate::ID));
}

#[test]
fn exact_native_values_and_independent_offset_free_report_clock_survive_roundtrip() {
    let original = point();
    assert!(original.is_valid());
    let restored: HyperscaleLogComponent = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    let mut changed = point();
    changed.catchup_distance_bytes = Counter::new(i64::MAX as u64 + 1);
    assert!(!changed.is_valid());
    changed = point();
    changed.last_reported_time_without_offset = Some("2026-11-18T12:00:00.003Z".into());
    assert!(!changed.is_valid());
    changed.last_reported_time_without_offset = None;
    changed.replica_id = None;
    changed.file_id = Some("1".into());
    changed.role = 255;
    changed.role_desc = None;
    assert!(changed.is_valid());
}

/// In an elastic pool the components are there without the role on the server, and only their process isn't known.
#[test]
fn the_report_of_a_database_in_a_pool_names_the_right_that_shows_its_server() {
    let component = point();
    let key = component.key().unwrap();
    let said = |unplaced: Option<UnplacedAnswer>| {
        let coverage = StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1, false);
        let coverage = coverage.with_unplaced(unplaced);
        let points = vec![ComponentPoint { key: &key, component: &component }];
        let context = context(&component.database_incarnation);
        let section = super::explain(&ComponentRead::from_original(context, None, &coverage, points, true).unwrap());
        serde_json::to_string(&section.unwrap().header.limitations).unwrap()
    };
    const ROLE: &str = "##MS_ServerStateReader##";
    assert!(!said(None).contains(ROLE));
    let missing = UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale")).needs(ROLE);
    assert!(said(Some(missing)).contains(ROLE));
}

#[test]
fn component_read_keeps_body_completion_partial_gaps_and_duplicate_component_identity_independent() {
    let first = point();
    let first_key = first.key().unwrap();
    let read_context = context(&first.database_incarnation);
    let one = StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1, false);
    assert!(
        ComponentRead::from_original(
            read_context.clone(),
            None,
            &one,
            vec![ComponentPoint { key: &first_key, component: &first }],
            true,
        )
        .is_ok()
    );
    assert!(ComponentRead::from_original(read_context.clone(), None, &one, vec![], false).is_ok());
    assert!(ComponentRead::from_original(read_context.clone(), None, &one, vec![], true).is_err());

    let empty = StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 0, false);
    assert!(ComponentRead::from_original(read_context.clone(), None, &empty, vec![], true).is_ok());

    let two = StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 2, false);
    let mut second = point();
    second.component_id = second.component_id.to_ascii_uppercase();
    second.role = 1;
    second.last_reported_time_without_offset = None;
    let second_key = second.key().unwrap();
    assert!(
        ComponentRead::from_original(
            read_context.clone(),
            None,
            &two,
            vec![
                ComponentPoint { key: &first_key, component: &first },
                ComponentPoint { key: &second_key, component: &second },
            ],
            true,
        )
        .is_err()
    );

    let oversized = StateSourceCoverage::observed(
        HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        MAX_HYPERSCALE_LOG_COMPONENT_ROWS + 1,
        false,
    );
    assert!(ComponentRead::from_original(read_context, None, &oversized, vec![], false).is_err());
}
