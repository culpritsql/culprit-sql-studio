//! Scripted operational-scan acquisition through the driver's real `operations::collect_with`.
use crate::{
    probe::{Probe, QueryStoreProbe, server_info},
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{Coverage, Environment, UtcInstant};
use culprit_mssql_knowledge::{
    catalog::projection::CatalogRows,
    cleanup::capture::ScanCleanup,
    platform::Deployment,
    row::NativeRow,
    scan::{MssqlAcquisition, MssqlScanOriginals, PopulationWorkloads, WorkloadRead, database_fields},
};
use culprit_protocol::CollectionTarget;

pub async fn operational_scan_acquisition(
    taken_at: &str,
    target: CollectionTarget,
    suspect_row: NativeRow,
) -> MssqlAcquisition {
    let identity = target.database().cloned().expect("database-scoped operational scan");
    let database = identity.database.clone();
    let responses = vec![
        Ok(vec![replace(
            &crate::operations::native::test_support::space_row(),
            &[("database_name", Val::Text(database.clone()))],
        )]),
        Ok(vec![
            replace(
                &crate::operations::native::test_support::space_row(),
                &[("database_name", Val::Text(database.clone()))],
            ),
            replace(
                &crate::operations::native::test_support::file_row(),
                &[("database_name", Val::Text(database.clone()))],
            ),
        ]),
        Ok(vec![crate::operations::native::test_support::temp_space_row()]),
        Ok(vec![]),
        Ok(vec![Rec::from_native(suspect_row)]),
    ];
    let mut io = FakeRead::new(responses);
    let probe = Probe {
        version: "16.0.4135.4".into(),
        major: 16,
        edition: "Standard Edition (64-bit)".into(),
        engine_edition: 3,
        database: database.clone(),
        data_bytes: None,
        can_view_database_state: Some(true),
        can_view_server_state: Some(false),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        login: "admin".into(),
        user: "dbo".into(),
        started_at: None,
        query_store: QueryStoreProbe::Failed(crate::read::invalid_data()),
        deployment: Deployment::from_observation(3, None, false, None),
    };
    let server = server_info(&probe, vec![], vec![], crate::conn::standalone_owner());
    let storage = crate::operations::collect_with(&mut io, &probe, target, &server, Some(&identity)).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);

    let mut base = database_fields(
        "scripted-operational-scan".into(),
        "scripted".into(),
        Environment::Local,
        UtcInstant::parse(taken_at).unwrap(),
        0.0,
        server,
    );
    base.identity = Some(identity);
    let originals = MssqlScanOriginals {
        cleanup: ScanCleanup::default(),
        catalog: CatalogRows::default(),
        indexed_views: None,
        database_properties: None,
        resources: vec![],
        posture: None,
        storage,
        page_waits: None,
        jobs: None,
        compiler_gateways: None,
        compilation: None,
        task_space: None,
        memory_failures: None,
        extended_events: None,
        pressure: None,
        plan_cache: None,
        tuning: None,
    };
    MssqlAcquisition {
        base,
        originals,
        followup_coverage: vec![],
        workloads: PopulationWorkloads {
            requested: WorkloadRead { workload: None, waits: vec![], coverage: Coverage::default() },
            populations: vec![],
            catalog: None,
        },
    }
}
