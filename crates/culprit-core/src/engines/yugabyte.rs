//! YugabyteDB: PostgreSQL's SQL grammar over DocDB's distributed LSM storage.
use super::{NativeEngineSpec, OperationalDashboard};
use crate::facts::yugabyte::{node_resources, termination_history};
use crate::retained_synthesis::collected_evidence::catalogs;

pub(super) struct Yugabyte;

impl NativeEngineSpec for Yugabyte {
    super::provide_policies! {
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        evidence: NativeCheckEvidence,
        sections: NativeSections,
        statements: NativeStatementCounters,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        history: NativeHistory,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        scan: NativeScan,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_yugabyte_knowledge::catalog_scan::archive::Archive::default())
    }

    fn session_census(&self) -> &dyn super::NativeCensus {
        &super::postgres_family::SessionCensus
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        None
    }
}

impl super::NativeSections for Yugabyte {
    fn own_tiles(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> Option<culprit_checks::views::dashboard::health::OperationalTiles> {
        let policy = culprit_yugabyte_knowledge::own_policies::ENGINE.policies.dashboard.as_ref()?;
        let mut tiles = input.readings.tiles(&input.findings, policy);
        let snapshot = input.source.wire();
        if input.readings.pressure.is_none_or(|pressure| pressure.signals.is_empty())
            && let Some(nodes) =
                culprit_yugabyte_knowledge::dashboard::nodes(node_resources(snapshot), input.readings.sources)
        {
            tiles.health = culprit_checks::views::dashboard::health::attach_operational(&input.findings, nodes);
        }
        tiles.failures =
            culprit_yugabyte_knowledge::dashboard::terminations(termination_history(snapshot), input.readings.sources);
        Some(tiles)
    }
}

impl super::NativeStatementCounters for Yugabyte {
    fn retries(
        &self,
        point: &culprit_protocol::StatementPoint<'_>,
    ) -> Option<(crate::StatementRetryCounts, Vec<culprit_model::Metric>)> {
        let counts = culprit_yugabyte_knowledge::statement_metrics::statement_retries(point)?;
        Some((counts, culprit_yugabyte_knowledge::retries::outcome_metrics(&counts)))
    }
}

impl super::NativeChecks for Yugabyte {
    fn invalid_index<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        scans: &culprit_checks::indexes::filter_groups::PreparedScans<'a>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 'a>>> {
        crate::analysis::checks::postgres::invalid_index_check(source, scans)
    }
}

impl super::NativeCatalogPolicy for Yugabyte {
    fn table_ddl_source(
        &self,
        table: &crate::TableStat,
        primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        culprit_yugabyte_knowledge::schema::table_ddl_source(
            table.docdb(),
            primary_key.map(|pk| (&pk.base, pk.docdb())),
        )
    }

    fn index_key_layout<'a>(&self, index: &'a crate::IndexStat) -> culprit_checks::indexes::catalog::KeyLayout<'a> {
        culprit_yugabyte_knowledge::catalog_scan::index_key_layout(&index.kind, index.docdb())
    }

    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, source: &crate::IndexStat) -> bool {
        source.docdb().is_some()
    }
}

impl super::NativeCheckEvidence for Yugabyte {
    fn index_catalog_problem(
        &self,
        snapshot: &crate::SnapshotDraft,
        judged: &dyn Fn(&str, &str) -> bool,
    ) -> Option<culprit_model::LocalizedText> {
        let missing = snapshot
            .indexes
            .iter()
            .filter(|index| judged(&index.schema, &index.table))
            .any(|index| index.docdb().is_none());
        culprit_yugabyte_knowledge::evidence_rules::index_catalog_problem(&snapshot.sources, missing)
    }

    fn query_has_internal_retries(&self, source: &crate::SnapshotDraft, query_id: &str) -> bool {
        source
            .workload
            .as_ref()
            .and_then(|workload| workload.query(query_id))
            .and_then(qualified_query_retries)
            .is_some_and(|(_, _, counts)| counts.total.is_some())
    }
}

impl catalogs::CatalogProjection for culprit_yugabyte_knowledge::catalog_scan::archive::Archive {
    fn scope(&self) -> culprit_protocol::synthesis_catalog::CatalogPolicy {
        culprit_yugabyte_knowledge::catalog_scan::archive::POLICY
    }

    fn project(
        &mut self,
        catalog: &mut catalogs::CatalogContext,
        native: &crate::telemetry::StateSnapshotDescription,
        input: u16,
        original: &crate::evidence::NativeProjection<'_>,
    ) -> culprit_model::Result<()> {
        let projected = self.project_dataset(
            &native.dataset,
            catalogs::bindings::catalog_points(original),
            catalogs::bindings::catalog_definitions(original),
        );
        catalog.bind_projection(native.dataset, input, projected)
    }

    fn finish(self: Box<Self>, catalog: &mut catalogs::CatalogContext) {
        catalog.finish_constraint_issues();
    }
}

fn qualified_query_retries(
    query: &crate::QueryStat,
) -> Option<(
    &culprit_model::identity::NativeQueryIdentity,
    culprit_model::identity::SharedResourceIdentity,
    culprit_yugabyte_knowledge::retries::StatementRetryCounts,
)> {
    let identity = query.native_identity.as_ref()?;
    let costs = query.costs.as_ref()?.docdb()?;
    let (member, counts) = costs.query_retries(&query.id, identity)?;
    Some((identity, member, counts))
}

pub(crate) fn retry_diagnosis(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_yugabyte_knowledge::retry_check::InternalRetriesDiagnosis {
    use culprit_yugabyte_knowledge::retry_check::{InternalRetriesDiagnosis, RetryReading};

    let rows = scan
        .application_queries()
        .filter_map(|(query_position, _)| {
            let (identity, member, counts) = qualified_query_retries(&source.wire().queries()[query_position])?;
            Some(RetryReading { query_position, identity: identity.clone(), member, counts })
        })
        .collect();
    let origin = crate::analysis::scan_origin(source, scan.base());
    InternalRetriesDiagnosis::bind(culprit_check_kit::Contributed::new(origin, rows))
}

#[cfg(test)]
mod tests {
    use culprit_yugabyte_portable::session_target;

    #[test]
    fn session_identity_validation_keeps_native_scope_and_rejects_malformed_targets() {
        let roster = culprit_portable_roster::builtin_roster();
        let yugabyte_profile =
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE).spec();
        let node = "3d2d9e10-555b-4ae2-a683-a8402505e416";
        for started in ["2026-10-23T21:00:00.123456Z", "2026-10-23T21:00:00+03:00", "2026-10-23 21:00:00.123456+00"] {
            let id = format!("{node}/42/{started}");
            assert!(yugabyte_profile.validate_session_id(&id).is_ok());
            let (parsed, pid, at) = session_target(&id).unwrap();
            assert_eq!(parsed, node.replace('-', ""));
            assert_eq!(pid, 42);
            assert_eq!(at, started);
            for other in [
                culprit_portable_roster::engine_ids::POSTGRES,
                culprit_portable_roster::engine_ids::MSSQL,
                culprit_portable_roster::engine_ids::MYSQL,
            ] {
                assert!(crate::test_support::engine(&roster, &other).spec().validate_session_id(&id).is_err());
                assert!(crate::test_support::engine(&roster, &other).spec().validate_session_id("42").is_ok());
            }
        }
        for id in [
            "42".to_string(),
            format!("{node}/0/2026-10-23T21:00:00Z"),
            format!("{node}/-1/2026-10-23T21:00:00Z"),
            format!("{node}/2147483648/2026-10-23T21:00:00Z"),
            format!("{node}/42/2026-02-31T21:00:00Z"),
            format!("{node}/42/2026-10-23T21:00:00Z/extra"),
            format!("{node}/42/2026-10-23T21:00:00Z'; SELECT 1;--"),
            "x/42/2026-10-23T21:00:00Z".into(),
            "x/".repeat(1000),
        ] {
            assert!(yugabyte_profile.validate_session_id(&id).is_err(), "{id}");
            assert!(culprit_yugabyte_portable::PROFILE.dialect().end_session_advice(&id).is_none());
        }
    }
}
