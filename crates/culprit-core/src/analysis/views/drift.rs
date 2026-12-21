//! Environment drift between two reports of the same engine: tables, columns, indexes, settings and version.

use crate::analysis::indexes::IndexCatalogRows;
use crate::{IndexStat, Report, SnapshotDraft as Snapshot};
#[cfg(test)]
use culprit_checks::views::drift::same_type;
use culprit_checks::views::drift::{DriftInput, DriftSideId, DriftSnapshot};
use culprit_model::reports::drift::Drift;

pub fn drift_in(
    a: &Report,
    b: &Report,
    a_engine: culprit_model::engine_access::EngineAccess,
    b_engine: culprit_model::engine_access::EngineAccess,
) -> Drift {
    drift_with_policies(a, b, a_engine, b_engine, crate::engines::builtin_analysis_policies())
}

pub fn drift_with_policies(
    a: &Report,
    b: &Report,
    a_engine: culprit_model::engine_access::EngineAccess,
    b_engine: culprit_model::engine_access::EngineAccess,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Drift {
    let (sa, sb) = (&a.snapshot, &b.snapshot);
    let snap_a = build_snapshot(sa);
    let snap_b = build_snapshot(sb);

    let non_config_settings = policies.non_config_settings_for(a_engine.resolved());
    let target_a = IndexTarget::open(sa, a_engine);
    let target_b = IndexTarget::open(sb, b_engine);
    let create_index_sql = |source_side: DriftSideId, index_pos: usize| match source_side {
        DriftSideId::A => target_b.as_ref()?.create_sql(sa.indexes.get(index_pos)?),
        DriftSideId::B => target_a.as_ref()?.create_sql(sb.indexes.get(index_pos)?),
    };

    culprit_checks::views::drift::drift(DriftInput {
        a: &snap_a,
        b: &snap_b,
        profiles: (a_engine.profile(), b_engine.profile()),
        non_config_settings,
        create_index_sql: &create_index_sql,
    })
}

fn build_snapshot(s: &Snapshot) -> DriftSnapshot<'_> {
    DriftSnapshot {
        connection: &s.connection,
        environment: s.environment,
        engine: &s.server.engine,
        product: &s.server.product,
        version: &s.server.version,
        database: &s.server.database,
        taken_at: &s.taken_at,
        catalog: IndexCatalogRows::from_snapshot(s).comparison(),
        columns: &s.columns,
        foreign_keys: &s.foreign_keys,
        constraints: &s.constraints,
        settings: &s.settings,
    }
}

/// Drift always builds a statement under the destination's catalog and grammar.
struct IndexTarget<'a> {
    server: culprit_model::ResolvedServer<'a>,
    catalog: IndexCatalogRows<'a>,
    policy: &'static dyn crate::NativeCatalogPolicy,
}

impl<'a> IndexTarget<'a> {
    fn open(snapshot: &'a Snapshot, engine: culprit_model::engine_access::EngineAccess) -> Option<Self> {
        let server = culprit_model::ResolvedServer::open(&snapshot.server, engine.resolved()).ok()?;
        Some(Self {
            server,
            catalog: IndexCatalogRows::from_snapshot(snapshot),
            policy: crate::native_spec(server.engine()).catalog(),
        })
    }

    fn create_sql(&self, index: &IndexStat) -> Option<culprit_model::SuggestedSql> {
        let table = self.catalog.table(&index.schema, &index.table);
        if !self.policy.permits_drift_index(table, index) {
            return None;
        }
        culprit_check_kit::index_findings::recreate_index(
            self.server,
            table.and_then(|table| table.kind.as_deref()),
            &index.base,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{IndexTarget, Report, Snapshot, same_type};
    use culprit_model::reports::drift::{DriftKind, DriftPresence};

    #[test]
    fn drift_requires_the_target_server_owner_before_generating_index_sql() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let index = snapshot.indexes.iter().find(|index| index.name == "ix_orders_channel").unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let access = |id| culprit_model::engine_access::EngineAccess::admitted(roster.require(id).unwrap());
        assert!(IndexTarget::open(&snapshot, access(&snapshot.server.engine)).unwrap().create_sql(index).is_some());
        assert!(IndexTarget::open(&snapshot, access(&culprit_portable_roster::engine_ids::POSTGRES)).is_none());
    }

    #[test]
    fn a_foreign_table_kind_cannot_suppress_an_ordinary_unique_index() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut index = snapshot.indexes.iter().find(|index| index.name == "ix_orders_channel").unwrap().clone();
        index.is_unique = true;
        let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine);
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
        let create = IndexTarget::open(&snapshot, engine).unwrap().create_sql(&index).expect("ordinary unique index");
        for kind in ["hypertable", "timescale-unresolved"] {
            let table = snapshot.tables.iter_mut().find(|t| t.schema == index.schema && t.name == index.table).unwrap();
            table.kind = Some(kind.to_owned());
            assert_eq!(IndexTarget::open(&snapshot, engine).unwrap().create_sql(&index).as_ref(), Some(&create));
        }
    }

    #[test]
    fn unique_hypertable_index_requires_every_target_dimension() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        let mut index = snapshot.indexes[0].clone();
        let table = snapshot.tables.iter_mut().find(|t| t.schema == index.schema && t.name == index.table).unwrap();
        table.kind = Some("hypertable".into());
        table.storage = Some(crate::TableStorage {
            hypertable: Some(culprit_postgres_knowledge::timescale::HypertableStorage {
                dimensions: vec!["observed_at".into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        index.is_primary_key = false;
        index.is_clustered = false;
        index.is_unique = true;
        index.columns = vec!["device_id".into()];
        let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine);
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
        assert!(IndexTarget::open(&snapshot, engine).unwrap().create_sql(&index).is_none());
        index.columns.push("observed_at DESC".into());
        let advice = IndexTarget::open(&snapshot, engine).unwrap().create_sql(&index);
        let sql = crate::test_support::granted_suggested(owner.spec(), advice.as_ref()).unwrap();
        assert!(
            sql.starts_with("CREATE UNIQUE INDEX")
                && !sql.contains("CONCURRENTLY")
                && !sql.contains("transaction_per_chunk")
        );
    }

    #[test]
    fn integer_display_widths_are_not_drift() {
        assert!(same_type("int", "int(11)"));
        assert!(same_type("bigint unsigned", "bigint(20) unsigned"));
        assert!(!same_type("tinyint(1)", "tinyint(4)"));
        assert!(!same_type("int", "bigint"));
        assert!(same_type("VARCHAR(20)", "varchar(20)"));
    }

    fn report(name: &str) -> Report {
        let text = include_str!("../../../../../fixtures/mssql-demo.report.json");
        let mut r: Report = serde_json::from_str(text).unwrap();
        r.snapshot.connection = name.into();
        r
    }

    #[test]
    fn identical_reports_have_no_drift() {
        let d = {
            let previous: &crate::Report = &report("alpha");
            let current: &crate::Report = &report("prod");
            let previous_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&previous.snapshot.server.engine))
                    .unwrap();
            let current_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine)).unwrap();
            let previous_owner = previous_roster.require(&previous.snapshot.server.engine).unwrap();
            let current_owner = current_roster.require(&current.snapshot.server.engine).unwrap();
            crate::analysis::drift_in(
                previous,
                current,
                culprit_model::engine_access::EngineAccess::admitted(previous_owner),
                culprit_model::engine_access::EngineAccess::admitted(current_owner),
            )
        };
        assert!(d.items.is_empty(), "{:?}", d.items);
        assert_eq!(d.summary, "No differences in tables, columns, indexes or settings.");
    }

    #[test]
    fn finds_missing_renamed_and_changed_indexes_columns_and_settings() {
        let a = report("alpha");
        let mut b = report("prod");
        let s = &mut b.snapshot;
        let gone = s.tables.pop().unwrap();
        let kept = |schema: &str, table: &str| !(schema == gone.schema && table == gone.name);
        let dropped = s
            .indexes
            .iter()
            .position(|i| kept(&i.schema, &i.table) && !i.is_primary_key && !i.is_clustered && !i.is_unique)
            .unwrap();
        let dropped = s.indexes.remove(dropped);
        let renamed = s.indexes.iter_mut().find(|i| kept(&i.schema, &i.table) && !i.is_primary_key).unwrap();
        let old_name = renamed.name.clone();
        renamed.name = format!("{old_name}_v2");
        s.columns.iter_mut().find(|c| kept(&c.schema, &c.table)).unwrap().data_type = "bigint".into();
        let setting = &mut s.settings[0];
        setting.value = format!("{}-changed", setting.value);

        let d = {
            let previous: &crate::Report = &a;
            let current: &crate::Report = &b;
            let previous_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&previous.snapshot.server.engine))
                    .unwrap();
            let current_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine)).unwrap();
            let previous_owner = previous_roster.require(&previous.snapshot.server.engine).unwrap();
            let current_owner = current_roster.require(&current.snapshot.server.engine).unwrap();
            crate::analysis::drift_in(
                previous,
                current,
                culprit_model::engine_access::EngineAccess::admitted(previous_owner),
                culprit_model::engine_access::EngineAccess::admitted(current_owner),
            )
        };
        let missing =
            d.items.iter().find(|i| i.kind == DriftKind::Index && i.presence == DriftPresence::OnlyA).unwrap();
        assert!(missing.subject.ends_with(&dropped.name), "{missing:?}");
        assert_eq!(missing.sql_for.as_deref(), Some("prod"));
        assert!(
            crate::test_support::granted_suggested(
                crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &b.snapshot.server.engine)
                    .spec(),
                missing.sql.as_ref()
            )
            .as_deref()
            .unwrap()
            .contains(&dropped.name)
        );
        assert!(missing.title.contains("in alpha that prod lacks"));
        assert!(d.items.iter().any(|i| i.presence == DriftPresence::Renamed && i.title.contains(&old_name)));
        assert!(d.items.iter().any(|i| i.kind == DriftKind::Column && i.title.contains("bigint")));
        assert!(d.items.iter().any(|i| i.kind == DriftKind::Setting));
        assert!(d.items.iter().any(|i| i.kind == DriftKind::Table && i.presence == DriftPresence::OnlyA));
        assert!(d.summary.starts_with(&format!("{} differences", d.items.len() - 1)), "{}", d.summary);
        assert!(d.summary.ends_with("One index only differs by name."), "{}", d.summary);
        assert_eq!(d.items[0].kind, DriftKind::Index, "indexes lead");
    }

    #[test]
    fn different_engines_are_not_compared() {
        let a = report("alpha");
        let mut b = report("prod");
        b.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
        let d = {
            let previous: &crate::Report = &a;
            let current: &crate::Report = &b;
            let previous_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&previous.snapshot.server.engine))
                    .unwrap();
            let current_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine)).unwrap();
            let previous_owner = previous_roster.require(&previous.snapshot.server.engine).unwrap();
            let current_owner = current_roster.require(&current.snapshot.server.engine).unwrap();
            crate::analysis::drift_in(
                previous,
                current,
                culprit_model::engine_access::EngineAccess::admitted(previous_owner),
                culprit_model::engine_access::EngineAccess::admitted(current_owner),
            )
        };
        assert_eq!(d.items.len(), 1);
        assert!(d.summary.contains("same engine"));
    }

    fn comparisons(a: &Report, b: &Report) -> (super::Drift, Vec<crate::ChangeEvent>) {
        let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &a.snapshot.server.engine);
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
        let drift = super::drift_in(a, b, engine, engine);
        let changes = crate::analysis::history_diff::diff_in(Some(&a.snapshot), &b.snapshot, Vec::new(), engine);
        (drift, changes)
    }

    #[test]
    fn trigger_identity_survives_unknown_events_without_claiming_a_redefinition() {
        use culprit_model::{catalog::options::trigger, events::EventAction};
        let mut a: Report =
            serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
        let mut b = a.clone();
        b.snapshot.taken_at = "2026-10-17T21:01:15Z".into();
        a.snapshot.tables[0].storage.get_or_insert_with(Default::default).options =
            vec![trigger("lost", "U"), trigger("gained", ""), trigger("changed", "U"), trigger("dropped", "")];
        b.snapshot.tables[0].storage.get_or_insert_with(Default::default).options =
            vec![trigger("lost", ""), trigger("gained", "D"), trigger("changed", "D"), trigger("created", "")];

        let (drift, changes) = comparisons(&a, &b);
        for name in ["lost", "gained"] {
            assert!(!drift.items.iter().any(|item| item.subject.ends_with(name)));
            assert!(!changes.iter().any(|event| event.object.as_deref() == Some(name)));
        }
        for (name, presence, action) in [
            ("changed", DriftPresence::Different, EventAction::Changed),
            ("dropped", DriftPresence::OnlyA, EventAction::Dropped),
            ("created", DriftPresence::OnlyB, EventAction::Created),
        ] {
            assert!(drift.items.iter().any(|item| item.subject.ends_with(name) && item.presence == presence));
            assert!(changes.iter().any(|event| event.object.as_deref() == Some(name) && event.action == Some(action)));
        }
    }

    #[test]
    fn digest_loss_counters_never_appear_as_configuration_changes() {
        use culprit_model::{catalog::Setting, events::EventKind};
        use culprit_mysql_knowledge::settings::{DIGEST_LOST, UNTRACKED_MS, UNTRACKED_STATEMENTS};
        let mut a: Report =
            serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.report.json")).unwrap();
        let mut b = a.clone();
        b.snapshot.taken_at = "2026-10-12T12:09:00Z".into();
        let row = |name: &str, value: &str| Setting {
            name: name.into(),
            value: value.into(),
            default_value: None,
            scope: "status".into(),
        };
        let consumer = "performance_schema.consumer.statements_digest";
        for (snapshot, count, enabled) in [(&mut a.snapshot, "0", "YES"), (&mut b.snapshot, "100", "NO")] {
            snapshot.settings = [DIGEST_LOST, UNTRACKED_STATEMENTS, UNTRACKED_MS]
                .map(|name| row(name, count))
                .into_iter()
                .chain([row(consumer, enabled)])
                .collect();
        }

        let (drift, changes) = comparisons(&a, &b);
        let settings: Vec<_> = drift
            .items
            .iter()
            .filter(|item| item.kind == DriftKind::Setting)
            .map(|item| item.subject.as_str())
            .collect();
        let events: Vec<_> = changes
            .iter()
            .filter(|event| event.kind == EventKind::Setting)
            .map(|event| event.object.as_deref())
            .collect();
        assert_eq!(settings, [consumer]);
        assert_eq!(events, [Some(consumer)]);
    }

    #[test]
    fn catalog_comparisons_keep_a_quoted_column_distinct_from_two_foreign_key_columns() {
        use culprit_model::events::EventAction;
        let mut a = report("same");
        let mut b = report("same");
        a.snapshot.taken_at = "2026-10-12T10:00:00Z".into();
        b.snapshot.taken_at = "2026-10-12T11:00:00Z".into();
        let original = &mut a.snapshot.foreign_keys[0];
        original.name = "fk_quoted".into();
        original.columns = vec!["warehouse,order".into()];
        original.ref_columns = vec!["site,id".into()];
        let replacement = &mut b.snapshot.foreign_keys[0];
        replacement.name = "fk_composite".into();
        replacement.columns = vec!["warehouse".into(), "order".into()];
        replacement.ref_columns = vec!["site".into(), "id".into()];
        let (drift, changes) = comparisons(&a, &b);
        for (name, presence, action) in [
            ("fk_quoted", DriftPresence::OnlyA, EventAction::Dropped),
            ("fk_composite", DriftPresence::OnlyB, EventAction::Created),
        ] {
            assert_eq!(
                drift.items.iter().filter(|item| item.subject.ends_with(name) && item.presence == presence).count(),
                1,
                "{name} in drift"
            );
            assert_eq!(
                changes
                    .iter()
                    .filter(|event| event.object.as_deref() == Some(name) && event.action == Some(action))
                    .count(),
                1,
                "{name} in history"
            );
        }
    }

    #[test]
    fn finds_foreign_key_constraint_and_trigger_drift() {
        let mut a = report("staging");
        let mut b = report("prod");
        a.snapshot.foreign_keys[0].delete_rule = Some("CASCADE".into());
        b.snapshot.foreign_keys[0].delete_rule = Some("NO_ACTION".into());
        let removed_fk = b.snapshot.foreign_keys.pop().unwrap();
        let tbl_schema = a.snapshot.tables[0].schema.clone();
        let tbl_name = a.snapshot.tables[0].name.clone();
        a.snapshot.tables[0].storage.get_or_insert_with(Default::default).options.push("trigger=trg_sync:IU".into());
        b.snapshot.constraints.push(culprit_model::catalog::ConstraintIssue {
            schema: tbl_schema,
            table: tbl_name,
            name: "ck_valid_amount".into(),
            kind: culprit_model::catalog::ConstraintKind::Check,
            disabled: false,
            inheritance_child: false,
        });

        let d = {
            let previous: &crate::Report = &a;
            let current: &crate::Report = &b;
            let previous_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&previous.snapshot.server.engine))
                    .unwrap();
            let current_roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine)).unwrap();
            let previous_owner = previous_roster.require(&previous.snapshot.server.engine).unwrap();
            let current_owner = current_roster.require(&current.snapshot.server.engine).unwrap();
            crate::analysis::drift_in(
                previous,
                current,
                culprit_model::engine_access::EngineAccess::admitted(previous_owner),
                culprit_model::engine_access::EngineAccess::admitted(current_owner),
            )
        };
        assert!(
            d.items
                .iter()
                .any(|i| i.title.contains("uses ON DELETE CASCADE in staging and ON DELETE NO_ACTION in prod"))
        );
        assert!(d.items.iter().any(|i| i.title.contains(&removed_fk.name) && i.presence == DriftPresence::OnlyA));
        assert!(d.items.iter().any(|i| i.title.contains("trg_sync") && i.presence == DriftPresence::OnlyA));
        assert!(d.items.iter().any(|i| i.title.contains("ck_valid_amount") && i.presence == DriftPresence::Different));
    }
}
