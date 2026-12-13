//! YugabyteDB: PostgreSQL's SQL grammar over DocDB's distributed LSM storage.
use super::{
    ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec, OperationalDashboard, key, t,
};
use crate::retained_synthesis::collected_evidence::catalogs;
use culprit_model::SettingChange;

use culprit_yugabyte_portable as portable;

pub(super) struct Yugabyte;

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    culprit_model::coverage::sources::TABLES,
    culprit_model::coverage::sources::INDEXES,
    culprit_model::coverage::sources::COLUMNS,
    culprit_model::coverage::sources::FOREIGN_KEYS,
    crate::source_id::SIZES,
    culprit_model::coverage::sources::TABLE_STORAGE,
    crate::source_id::CONSTRAINTS,
    crate::source_id::DOCDB_EPOCHS,
    crate::source_id::DOCDB_INDEX_USAGE,
    crate::source_id::DOCDB_PLAN_HISTORY,
    crate::source_id::DOCDB_ACTIVITY_HISTORY,
    crate::source_id::DOCDB_TERMINATIONS,
    crate::source_id::DOCDB_NODE_RESOURCES,
    culprit_model::coverage::sources::WORKLOAD,
    culprit_model::coverage::sources::QUERY_COSTS,
    culprit_model::coverage::sources::SETTINGS,
];

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        plan: &culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &["datfrozenxid_age", culprit_postgres_knowledge::statements::EVICTIONS_SETTING],
        short_plan_rule_labels: culprit_yugabyte_knowledge::family::plan_labels::SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[
            culprit_model::resources::signal_id::SESSION_LENGTH,
            culprit_model::resources::signal_id::SESSIONS_ABANDONED,
        ],
    };

impl NativeEngineSpec for Yugabyte {
    fn statement_evictions_setting(&self) -> Option<&'static str> {
        Some(culprit_postgres_knowledge::statements::EVICTIONS_SETTING)
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_yugabyte_knowledge::sql_lint::CONTRIBUTION
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_yugabyte_knowledge::evidence_rules::POLICY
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
        matches!(scope, "node" | "YSQL node" | "session")
            && culprit_yugabyte_knowledge::settings::READ.names().any(|key| key == name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_yugabyte_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[],
        }
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_yugabyte_knowledge::family::catalog::EDITOR_CATALOG)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: culprit_model::reports::dashboard::TileStatus::Unavailable,
            empty_message: key!("view.dashboard.replication.yugabyte"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable {
            explanation: key!("view.dashboard.waits.yugabyte"),
            source: Some(crate::source_id::DOCDB_ACTIVITY_HISTORY),
        }
    }

    fn native_wait_class(&self, native_type: &str) -> Option<culprit_model::waits::WaitClass> {
        culprit_yugabyte_knowledge::family::activity::wait_class(self.native_wait_mechanism(native_type), native_type)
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
        source: &str,
        sample: &culprit_protocol::StatementCounterSample,
    ) -> Option<culprit_yugabyte_portable::reports::StatementRetryCounts> {
        use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};
        if !sample.is_valid()
            || source != culprit_yugabyte_knowledge::statements::SOURCE
            || sample.scope != culprit_model::MeasurementScope::Node
            || sample.member.as_ref()? != &self.statement_counter_member(&sample.identity)?
        {
            return None;
        }
        let count = |name: &str| {
            let point = sample.totals.iter().find(|counter| {
                matches!(&counter.key, RuntimeMetricKey::Native(native) if native == name)
                    && counter.unit == RuntimeMetricUnit::Count
            })?;
            point.total.integer().map(|value| value.to_string())
        };
        culprit_yugabyte_portable::reports::StatementRetryCounts::recorded(
            count("ysql.total_retries"),
            count("ysql.conflict_retries"),
            count("ysql.read_restart_retries"),
        )
    }

    fn query_retries(
        &self,
        query: &crate::QueryStat,
    ) -> Option<(
        culprit_model::identity::SharedResourceIdentity,
        culprit_yugabyte_portable::reports::StatementRetryCounts,
    )> {
        let (_, member, counts) = qualified_query_retries(query)?;
        let text = |value: Option<culprit_model::Counter>| value.map(|count| count.get().to_string());
        let counts = culprit_yugabyte_portable::reports::StatementRetryCounts::recorded(
            text(counts.total),
            text(counts.conflicts),
            text(counts.read_restarts),
        )?;
        Some((member, counts))
    }

    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        let base = catalog.base();
        Ok(vec![Box::new(retry_diagnosis(source, base))])
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
        }
        change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
    }

    fn wait_report_notes(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _scope: culprit_model::waits::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        vec![t!("view.waits.note.yugabyte")]
    }

    fn table_ddl_source(&self, table: &crate::TableStat) -> culprit_model::catalog::TableDdlSource {
        culprit_yugabyte_knowledge::evidence_rules::table_ddl_source(
            table.storage.as_ref().and_then(|storage| storage.docdb.as_ref()),
        )
    }

    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, source: &crate::IndexStat) -> bool {
        source.docdb.is_some()
    }

    fn table_ddl_primary_key_columns(
        &self,
        pk: &crate::IndexStat,
        _syntax: &culprit_model::AdviceSyntax,
        out: &mut culprit_model::AdviceSqlBuilder,
    ) -> Result<(), culprit_model::i18n::Message> {
        let sharding = culprit_yugabyte_knowledge::evidence_rules::primary_key_sharding(pk.docdb.as_ref())?;
        ysql_native_keys(pk, &sharding.hash_columns, out);
        Ok(())
    }

    fn table_ddl_table_suffix(&self, table: &crate::TableStat, out: &mut culprit_model::AdviceSqlBuilder) {
        use culprit_yugabyte_portable::advice_fragments::{self as frag, family as fam};
        let Some(native) = table.storage.as_ref().and_then(|s| s.docdb.as_ref()) else {
            return;
        };
        out.fragment(frag::WITH_COLOCATION_OPEN)
            .fragment(if native.colocated { frag::TRUE } else { frag::FALSE })
            .fragment(fam::CLOSE_PAREN);
        if !native.colocated
            && native.hash_key_columns.unwrap_or(0) > 0
            && let Some(tablets) = native.tablets.filter(|t| *t > 1)
        {
            out.fragment(frag::SPLIT_INTO).number(i64::from(tablets)).fragment(frag::TABLETS);
        }
    }

    fn table_ddl_leading_note(&self, table: &crate::TableStat) -> Option<culprit_model::i18n::Message> {
        table
            .storage
            .as_ref()
            .and_then(|s| s.docdb.as_ref())
            .map(|_| culprit_model::message!("ui.schema_model.logical_ysql"))
    }
}

fn ysql_native_keys(index: &crate::IndexStat, hashes: &[String], out: &mut culprit_model::AdviceSqlBuilder) {
    use culprit_model::AdviceIdentifierQuote::Strict;
    let bare_column = |column: &str| {
        culprit_model::dialect::grammar::strip_direction(column)
            .trim_end_matches(|c: char| c.is_ascii_whitespace())
            .strip_suffix(" ASC")
            .or_else(|| culprit_model::dialect::grammar::strip_direction(column).strip_suffix(" asc"))
            .unwrap_or_else(|| culprit_model::dialect::grammar::strip_direction(column))
            .replace(['[', ']', '"', '`'], "")
            .to_ascii_lowercase()
    };
    use culprit_yugabyte_portable::advice_fragments::{self as frag, family as fam};
    let mut emitted = 0usize;
    if hashes.len() == 1 {
        out.schema_object(&hashes[0], Strict).fragment(frag::HASH);
        emitted += 1;
    } else if hashes.len() > 1 {
        out.fragment(fam::OPEN_PAREN);
        for (i, h) in hashes.iter().enumerate() {
            if i > 0 {
                out.fragment(fam::COMMA_SPACE);
            }
            out.schema_object(h, Strict);
        }
        out.fragment(frag::CLOSE_PAREN_HASH);
        emitted += 1;
    }
    for col in &index.columns {
        let col_bare = bare_column(col);
        if hashes.iter().any(|h| bare_column(h) == col_bare) {
            continue;
        }
        if emitted > 0 {
            out.fragment(fam::COMMA_SPACE);
        }
        let (name, desc) = crate::dialect::strip_asc_desc(col);
        out.schema_object(name, Strict).fragment(if desc { fam::DESC } else { frag::ASC });
        emitted += 1;
    }
}

fn qualified_query_retries(
    query: &crate::QueryStat,
) -> Option<(
    &culprit_model::identity::NativeQueryIdentity,
    culprit_model::identity::SharedResourceIdentity,
    culprit_yugabyte_knowledge::retries::RetryCounts,
)> {
    let identity = query.native_identity.as_ref()?;
    if query.id != identity.query_id {
        return None;
    }
    let member = culprit_yugabyte_knowledge::statements::counter_member(identity)?;
    let costs = query.costs.as_ref()?.docdb.as_ref()?;
    let counts = culprit_yugabyte_knowledge::retries::RetryCounts {
        total: costs.retries,
        conflicts: costs.conflict_retries,
        read_restarts: costs.read_restarts,
    };
    Some((identity, member, counts))
}

pub(crate) fn retry_diagnosis(
    source: crate::ResolvedSnapshot<'_>,
    base: &culprit_model::SnapshotBase,
) -> culprit_yugabyte_knowledge::retry_check::InternalRetriesDiagnosis {
    use culprit_check_kit::Contributed;
    use culprit_yugabyte_knowledge::retry_check::{InternalRetriesDiagnosis, RetryReading};

    let rows = crate::analysis::application_query_positions(source)
        .into_iter()
        .filter_map(|query_position| {
            let (identity, member, counts) = qualified_query_retries(&source.wire().queries()[query_position])?;
            Some(RetryReading { query_position, identity: identity.clone(), member, counts })
        })
        .collect();
    InternalRetriesDiagnosis::bind(
        Contributed::new(crate::analysis::scan_origin(source, base), rows),
        crate::analysis::support::query_handle_of,
    )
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
