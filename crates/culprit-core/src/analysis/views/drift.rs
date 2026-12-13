//! Environment drift between two reports of the same engine: tables, columns, indexes, settings and version.

use crate::analysis::indexes::IndexCatalogRows;
use crate::analysis::support::supports_online_index_in;
use crate::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, IndexStat, Report, SnapshotDraft as Snapshot};
use culprit_check_kit::index_definition::IndexDefinitionMatch;
#[cfg(test)]
use culprit_checks::views::drift::same_type;
use culprit_checks::views::drift::{
    DriftIndex, DriftInput, DriftItemOutput, DriftKindOutput, DriftOutput, DriftPresenceOutput, DriftSideId,
    DriftSideOutput, DriftSnapshot, DriftTable,
};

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
        (Some(i), Some(j)) if i.same_sharding(j) => IndexDefinitionMatch::Same,
        (Some(i), Some(j)) if i.docdb.is_none() || j.docdb.is_none() => IndexDefinitionMatch::Unknown,
        (Some(_), Some(_)) => IndexDefinitionMatch::Different,
        _ => IndexDefinitionMatch::Unknown,
    };
    let create_index_sql = |source_side: DriftSideId, index_pos: usize| match source_side {
        DriftSideId::A => sa.indexes.get(index_pos).and_then(|ix| create_sql(sb, ix, b_engine.profile())),
        DriftSideId::B => sb.indexes.get(index_pos).and_then(|ix| create_sql(sa, ix, a_engine.profile())),
    };

    let output = culprit_checks::views::drift::drift(DriftInput {
        a: &snap_a,
        b: &snap_b,
        profiles: (a_engine.profile(), b_engine.profile()),
        non_config_settings,
        compare_sharding: &compare_sharding,
        create_index_sql: &create_index_sql,
    });
    map_output(output)
}

fn build_tables(s: &Snapshot) -> Vec<DriftTable<'_>> {
    s.tables
        .iter()
        .map(|t| DriftTable {
            schema: &t.schema,
            name: &t.name,
            rows: t.rows,
            triggers: t.storage.as_ref().map(|st| st.triggers()).unwrap_or_default(),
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

fn map_side(side: DriftSideOutput) -> DriftSide {
    DriftSide {
        connection: side.connection,
        environment: side.environment,
        engine: side.engine,
        product: side.product,
        version: side.version,
        database: side.database,
        taken_at: side.taken_at,
    }
}

fn map_item(item: DriftItemOutput) -> DriftItem {
    DriftItem {
        kind: match item.kind {
            DriftKindOutput::Index => DriftKind::Index,
            DriftKindOutput::Table => DriftKind::Table,
            DriftKindOutput::Column => DriftKind::Column,
            DriftKindOutput::Setting => DriftKind::Setting,
            DriftKindOutput::Version => DriftKind::Version,
        },
        presence: match item.presence {
            DriftPresenceOutput::OnlyA => DriftPresence::OnlyA,
            DriftPresenceOutput::OnlyB => DriftPresence::OnlyB,
            DriftPresenceOutput::Different => DriftPresence::Different,
            DriftPresenceOutput::Renamed => DriftPresence::Renamed,
        },
        subject: item.subject,
        title: item.title,
        a: item.a,
        b: item.b,
        sql: item.sql,
        sql_for: item.sql_for,
    }
}

fn map_output(output: DriftOutput) -> Drift {
    Drift {
        a: map_side(output.a),
        b: map_side(output.b),
        summary: output.summary,
        items: output.items.into_iter().map(map_item).collect(),
    }
}

/// The statement that creates `index` (as defined on the other side) in `target`. Primary keys and clustered indexes
/// reshape the table, so they are left to a person.
fn create_sql(
    target: &Snapshot,
    index: &IndexStat,
    profile: &culprit_model::Profile,
) -> Option<culprit_model::SuggestedSql> {
    if index.is_primary_key || index.is_clustered || index.columns.is_empty() {
        return None;
    }
    if profile.requires_native_index_definition() {
        // Native definitions preserve composite HASH groups, ordered keys, collations and operator classes.
        // Rebuilding one from column names alone changes its distribution and may create a write hotspot.
        return index
            .definition
            .as_ref()
            .filter(|_| index.docdb.is_some())
            .map(|sql| culprit_model::SuggestedSql::engine_statement(format!("{};", sql.trim_end_matches(';'))));
    }
    let catalog = IndexCatalogRows::from_snapshot(target);
    let table = catalog.target(&index.schema, &index.table);
    if index.is_unique && matches!(table.kind, Some("hypertable" | "timescale-unresolved")) {
        let hypertable = catalog.table(&index.schema, &index.table)?.storage.as_ref()?.hypertable.as_ref()?;
        let keys = index.key_names();
        if hypertable.dimensions.is_empty() || !hypertable.dimensions.iter().all(|d| keys.contains(&d.as_str())) {
            return None;
        }
    }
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
    use super::{DriftKind, DriftPresence, Report, Snapshot, create_sql, same_type};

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
        assert!(create_sql(&snapshot, &index, owner.spec()).is_none());
        index.columns.push("observed_at DESC".into());
        let advice = create_sql(&snapshot, &index, owner.spec());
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
