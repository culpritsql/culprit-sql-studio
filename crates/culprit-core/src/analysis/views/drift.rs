//! Environment drift between two reports of the same engine: tables, columns, indexes, settings and version.

use crate::analysis::indexes::IndexCatalogRows;
use crate::analysis::support::supports_online_index_in;
use crate::{IndexStat, Report, SnapshotDraft as Snapshot};
use culprit_check_kit::index_definition::IndexDefinitionMatch;
#[cfg(test)]
use culprit_checks::views::drift::same_type;
use culprit_checks::views::drift::{DriftIndex, DriftInput, DriftSideId, DriftSnapshot, DriftTable};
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
    let a_tables = build_tables(sa);
    let b_tables = build_tables(sb);
    let a_indexes = build_indexes(sa);
    let b_indexes = build_indexes(sb);
    let snap_a = build_snapshot(sa, &a_tables, &a_indexes);
    let snap_b = build_snapshot(sb, &b_tables, &b_indexes);

    let non_config_settings = policies.non_config_settings_for(a_engine.resolved());
    let compare_sharding = |ai: usize, bi: usize| match (sa.indexes.get(ai), sb.indexes.get(bi)) {
        (Some(i), Some(j)) if i.key_layout().same(j.key_layout()) => IndexDefinitionMatch::Same,
        (Some(i), Some(j)) if i.docdb.is_none() || j.docdb.is_none() => IndexDefinitionMatch::Unknown,
        (Some(_), Some(_)) => IndexDefinitionMatch::Different,
        _ => IndexDefinitionMatch::Unknown,
    };
    let create_index_sql = |source_side: DriftSideId, index_pos: usize| match source_side {
        DriftSideId::A => sa.indexes.get(index_pos).and_then(|ix| create_sql(sb, ix, b_engine)),
        DriftSideId::B => sb.indexes.get(index_pos).and_then(|ix| create_sql(sa, ix, a_engine)),
    };

    culprit_checks::views::drift::drift(DriftInput {
        a: &snap_a,
        b: &snap_b,
        profiles: (a_engine.profile(), b_engine.profile()),
        non_config_settings,
        compare_sharding: &compare_sharding,
        create_index_sql: &create_index_sql,
    })
}

fn build_tables(s: &Snapshot) -> Vec<DriftTable<'_>> {
    s.tables
        .iter()
        .map(|t| DriftTable {
            schema: &t.schema,
            name: &t.name,
            rows: t.rows,
            triggers: t.storage.as_ref().map(|st| st.parsed_options().triggers().collect()).unwrap_or_default(),
        })
        .collect()
}

fn build_indexes(s: &Snapshot) -> Vec<DriftIndex<'_>> {
    s.indexes
        .iter()
        .map(|i| DriftIndex {
            schema: &i.schema,
            table: &i.table,
            name: &i.name,
            kind: &i.kind,
            columns: &i.columns,
            key_names: i.key_names(),
            opclasses: i.opclasses.as_deref(),
            include: &i.include,
            filter: i.filter.as_deref(),
            has_filter_facts: i.filter_facts.is_some(),
            is_unique: i.is_unique,
            is_primary_key: i.is_primary_key,
            is_clustered: i.is_clustered,
            is_disabled: i.is_disabled,
            sharding_clause: i.docdb.as_ref().map(|native| {
                if native.hash_columns.is_empty() {
                    " RANGE SHARDED".into()
                } else {
                    format!(" HASH ({})", native.hash_columns.join(", "))
                }
            }),
        })
        .collect()
}

fn build_snapshot<'a>(
    s: &'a Snapshot,
    tables: &'a [DriftTable<'a>],
    indexes: &'a [DriftIndex<'a>],
) -> DriftSnapshot<'a> {
    DriftSnapshot {
        connection: &s.connection,
        environment: s.environment,
        engine: &s.server.engine,
        product: &s.server.product,
        version: &s.server.version,
        database: &s.server.database,
        taken_at: &s.taken_at,
        tables,
        columns: &s.columns,
        indexes,
        foreign_keys: &s.foreign_keys,
        constraints: &s.constraints,
        settings: &s.settings,
    }
}

/// The statement that creates `index` (as defined on the other side) in `target`. Primary keys and clustered indexes
/// reshape the table, so they are left to a person.
fn create_sql(
    target: &Snapshot,
    index: &IndexStat,
    engine: culprit_model::engine_access::EngineAccess,
) -> Option<culprit_model::SuggestedSql> {
    if index.is_primary_key || index.is_clustered || index.columns.is_empty() {
        return None;
    }
    let catalog = IndexCatalogRows::from_snapshot(target);
    let native = crate::native_spec(engine.resolved());
    if !native.permits_drift_index(catalog.table(&index.schema, &index.table), index) {
        return None;
    }
    let profile = engine.profile();
    if profile.requires_native_index_definition() {
        // Native definitions preserve composite HASH groups, ordered keys, collations and operator classes.
        // Rebuilding one from column names alone changes its distribution and may create a write hotspot.
        return index
            .definition
            .as_ref()
            .map(|sql| culprit_model::SuggestedSql::engine_statement(format!("{};", sql.trim_end_matches(';'))));
    }
    let table = catalog.target(&index.schema, &index.table);
    let dialect = table.dialect(profile);
    let online = if supports_online_index_in(target, profile) {
        culprit_model::dialect::grammar::Online::Yes
    } else {
        culprit_model::dialect::grammar::Online::No
    };
    dialect
        .create_index_advice(&culprit_model::NewIndexSpec {
            target: culprit_model::AdviceRelation::Qualified { schema: table.schema, table: table.table },
            unique: index.is_unique,
            name: &index.name,
            keys: culprit_model::AdviceIndexKeys::Catalog(&index.columns),
            include: &index.include,
            filter: index.filter.as_deref(),
            online,
        })
        .map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::{Report, Snapshot, create_sql, same_type};
    use culprit_model::reports::drift::{DriftKind, DriftPresence};

    #[test]
    fn a_foreign_table_kind_cannot_suppress_an_ordinary_unique_index() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut index = snapshot.indexes.iter().find(|index| index.name == "ix_orders_channel").unwrap().clone();
        index.is_unique = true;
        let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine);
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
        let create = create_sql(&snapshot, &index, engine).expect("ordinary unique index");
        for kind in ["hypertable", "timescale-unresolved"] {
            let table = snapshot.tables.iter_mut().find(|t| t.schema == index.schema && t.name == index.table).unwrap();
            table.kind = Some(kind.to_owned());
            assert_eq!(create_sql(&snapshot, &index, engine).as_ref(), Some(&create));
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
        assert!(create_sql(&snapshot, &index, engine).is_none());
        index.columns.push("observed_at DESC".into());
        let advice = create_sql(&snapshot, &index, engine);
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
        let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &a.snapshot.server.engine);
        let engine = culprit_model::engine_access::EngineAccess::admitted(owner);

        let drift = super::drift_in(&a, &b, engine, engine);
        let changes = crate::analysis::history_diff::diff_in(Some(&a.snapshot), &b.snapshot, Vec::new(), engine);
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
