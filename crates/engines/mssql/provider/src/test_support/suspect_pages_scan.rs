//! Scripted operational-scan acquisition through the driver's real `operations::collect_with`.
use crate::{
    probe::{Probe, QueryStoreProbe, server_info},
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::{Coverage, Environment, UtcInstant};
use culprit_mssql_knowledge::{
    catalog::projection::CatalogRows,
    cleanup::capture::ScanCleanup,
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
            &culprit_mssql_knowledge::operations::reads::fixture::space_row(),
            &[("database_name", Val::Text(database.clone()))],
        )]),
        Ok(vec![
            replace(
                &culprit_mssql_knowledge::operations::reads::fixture::space_row(),
                &[("database_name", Val::Text(database.clone()))],
            ),
            replace(
                &culprit_mssql_knowledge::operations::reads::fixture::file_row(),
                &[("database_name", Val::Text(database.clone()))],
            ),
        ]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::fixture::temp_space_row()]),
        Ok(vec![]),
        Ok(vec![suspect_row]),
    ];
    let mut io = FakeRead::new(responses);
    let probe = Probe {
        version: "16.0.4135.4".into(),
        capabilities: crate::probe::observed(3, Some(16), false),
        edition: "Standard Edition (64-bit)".into(),
        database: database.clone(),
        data_bytes: None,
        can_view_database_state: Some(true),
        can_view_server_state: Some(false),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        login: "admin".into(),
        user: "dbo".into(),
        started_at: Ok(None),
        query_store: QueryStoreProbe::Failed(crate::read::invalid_data()),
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
        checked: vec![],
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
