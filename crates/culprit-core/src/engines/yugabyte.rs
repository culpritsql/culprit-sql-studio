//! YugabyteDB: PostgreSQL's SQL grammar over DocDB's distributed LSM storage.
use super::{NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_yugabyte_portable as portable;

pub(super) struct Yugabyte;

pub(crate) use culprit_yugabyte_knowledge::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Yugabyte {
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        Some(culprit_check_kit::partition_tail::PartitionPolicy::SequenceCapacity(
            culprit_yugabyte_knowledge::family::partition_bound::BOUNDS,
        ))
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_yugabyte_knowledge::sql_lint::CONTRIBUTION
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_yugabyte_knowledge::analysis_policy::EVIDENCE_POLICY
    }

    fn verifies_index_catalog_sharding(&self) -> bool {
        true
    }

    fn index_catalog_problem(
        &self,
        snapshot: &crate::SnapshotDraft,
        judged: &dyn Fn(&str, &str) -> bool,
    ) -> Option<String> {
        let missing = snapshot
            .indexes
            .iter()
            .filter(|index| judged(&index.schema, &index.table))
            .any(|index| index.docdb.is_none());
        culprit_yugabyte_knowledge::evidence_rules::index_catalog_problem(&snapshot.sources, missing)
    }

    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            inspect_slot: Some(portable::advice_fragments::family::slot_inspection_sql),
            ..Default::default()
        }
    }

    fn plain_setting_projection(&self) -> Option<super::PlainSettingProjection> {
        Some(culprit_yugabyte_knowledge::settings::project_observation)
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_yugabyte_knowledge::catalog_scan::archive::Archive::default())
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_yugabyte_knowledge::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_yugabyte_portable::PROFILE)
    }

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_yugabyte_knowledge::scan_sources::SCAN_SOURCES)
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_yugabyte_knowledge::family::catalog::EDITOR_CATALOG)
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        let mut tiles = input.readings.replica_lag(
            &input.findings,
            None,
            culprit_model::reports::dashboard::TileStatus::Unavailable,
            key!("view.dashboard.replication.yugabyte"),
        );
        let snapshot = input.source.wire();
        if input.readings.pressure.is_none_or(|pressure| pressure.signals.is_empty())
            && let Some(nodes) =
                culprit_yugabyte_knowledge::dashboard::nodes(snapshot.node_resources(), input.readings.sources)
        {
            tiles.health = culprit_checks::views::dashboard::health::attach_operational(&input.findings, nodes);
        }
        tiles.failures =
            culprit_yugabyte_knowledge::dashboard::terminations(snapshot.termination_history(), input.readings.sources);
        tiles
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_yugabyte_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_yugabyte_knowledge::wait_policy::WAITS
    }

    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        true
    }

    fn statement_counter_member(
        &self,
        identity: &culprit_model::identity::NativeQueryIdentity,
    ) -> Option<culprit_model::identity::SharedResourceIdentity> {
        culprit_yugabyte_knowledge::statements::counter_member(identity)
    }

    fn statement_retries(
        &self,
        point: &culprit_protocol::StatementPoint<'_>,
    ) -> Option<(crate::StatementRetryCounts, Vec<culprit_model::Metric>)> {
        let counts = culprit_yugabyte_knowledge::statement_metrics::statement_retries(point)?;
        Some((counts, culprit_yugabyte_knowledge::retries::outcome_metrics(&counts)))
    }

    fn has_statement_retry_total(&self, query: &crate::QueryStat) -> bool {
        qualified_query_retries(query).is_some_and(|(_, _, counts)| counts.total.is_some())
    }

    fn table_ddl_source(
        &self,
        table: &crate::TableStat,
        primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        culprit_yugabyte_knowledge::schema::table_ddl_source(
            table.storage.as_ref().and_then(|storage| storage.docdb.as_ref()),
            primary_key.map(|pk| (&pk.base, pk.docdb.as_ref())),
        )
    }

    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, source: &crate::IndexStat) -> bool {
        source.docdb.is_some()
    }

    fn worker_pressure_words(&self) -> culprit_checks::worker_pressure::WordsPolicy {
        use culprit_yugabyte_knowledge::family::connection_limit_words as connections;
        culprit_checks::worker_pressure::WordsPolicy {
            idle: Some(connections::idle),
            fix: Some(connections::fix),
            queue: None,
        }
    }

    fn invalid_index_check<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        scans: &culprit_checks::indexes::filter_groups::PreparedScans<'a>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 'a>>> {
        crate::analysis::checks::postgres::invalid_index_check(source, scans)
    }

    fn census_participant_databases<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(crate::telemetry::SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(
        &self,
        row: &crate::telemetry::ActivityObservation,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        if let Some(crate::telemetry::SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields, &row.key);
        }
    }

    fn project_session_client<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> Option<culprit_checks::views::session_census::client_groups::SessionFacts<'a>> {
        use culprit_checks::views::session_census::client_groups::SessionTimes;
        let context = row.session_context.as_deref()?;
        let crate::telemetry::SessionNativeContext::Postgres(native) = context.native.as_deref()? else {
            return None;
        };
        Some(crate::analysis::views::session_census::build_session_facts(
            row,
            context,
            native.client_database()?,
            SessionTimes::BackendUtc { started: &row.key.session.generation },
            None,
        ))
    }

    fn replication_conditions(
        &self,
        row: &crate::telemetry::ReplicationObservation,
        out: &mut Vec<culprit_model::replication::ReplicationCondition>,
    ) {
        if let Some((conditions, _)) = crate::analysis::views::replication::with_native_sample(
            row,
            culprit_yugabyte_knowledge::family::replica_view::conditions,
        ) {
            *out = conditions;
        }
    }

    fn describe_replication_sample<'a>(
        &self,
        row: &'a crate::telemetry::ReplicationObservation,
        out: &mut Option<(
            culprit_check_kit::replication::Details,
            Option<&'a culprit_model::replication::NativeReplicationSample>,
        )>,
    ) {
        *out = crate::analysis::views::replication::with_native_sample(
            row,
            culprit_yugabyte_knowledge::family::replica_view::explain,
        )
        .map(|(details, sample)| (details, Some(sample)));
    }

    fn index_key_layout<'a>(&self, index: &'a crate::IndexStat) -> culprit_checks::indexes::catalog::KeyLayout<'a> {
        culprit_yugabyte_knowledge::catalog_scan::index_key_layout(&index.kind, index.docdb.as_ref())
    }
}

impl catalogs::CatalogProjection for culprit_yugabyte_knowledge::catalog_scan::archive::Archive {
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
    let costs = query.costs.as_ref()?.docdb.as_ref()?;
    let (member, counts) = costs.query_retries(&query.id, identity)?;
    Some((identity, member, counts))
}

pub(crate) fn retry_diagnosis(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_yugabyte_knowledge::retry_check::InternalRetriesDiagnosis {
    use culprit_check_kit::Contributed;
    use culprit_yugabyte_knowledge::retry_check::{InternalRetriesDiagnosis, RetryReading};

    let rows = scan
        .application_queries()
        .filter_map(|(query_position, _)| {
            let (identity, member, counts) = qualified_query_retries(&source.wire().queries()[query_position])?;
            Some(RetryReading { query_position, identity: identity.clone(), member, counts })
        })
        .collect();
    InternalRetriesDiagnosis::bind(Contributed::new(crate::analysis::scan_origin(source, scan.base()), rows))
}

#[cfg(test)]
mod tests {
    use culprit_model::dialect::grammar::NewIndex;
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
            assert!(culprit_yugabyte_portable::PROFILE.dialect().end_session(&id).is_none());
        }
    }
    #[test]
    fn indexes_preserve_range_access_and_session_actions_require_node_identity() {
        let keys = vec!["created_at".into(), "id DESC".into()];
        let sql = culprit_yugabyte_portable::PROFILE
            .dialect()
            .create_index(&NewIndex {
                target: "public.orders",
                unique: false,
                name: "by_time",
                keys: &keys,
                include: &[],
                filter: None,
                online: culprit_model::dialect::grammar::Online::Unknown,
            })
            .unwrap();
        assert!(sql.contains("(created_at ASC, id DESC)"));
        assert!(!sql.contains("CONCURRENTLY"));
        assert!(culprit_yugabyte_portable::PROFILE.dialect().end_session("42").is_none());
        let sql = culprit_yugabyte_portable::PROFILE
            .dialect()
            .end_session("3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00Z")
            .unwrap();
        assert!(
            sql.contains("yb_get_local_tserver_uuid")
                && sql.contains("backend_start")
                && sql.contains("client backend")
        );
    }
}
