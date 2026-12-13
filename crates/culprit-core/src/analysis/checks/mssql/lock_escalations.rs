//! Bind measured lock counters and admitted statement candidates to SQL Server's escalation diagnosis.

use culprit_check_kit::index_findings::enforced_foreign_keys;
use culprit_check_kit::statement_handle::{first_verb, writes_table_in};
use culprit_model::{
    engine_access::EngineAccess,
    finding::{Category, CheckInfo},
    sql::main_statement,
    t,
};
use culprit_portable_roster::BuiltinPlanExt;

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{check_monitoring_query, check_queries_touching, query_handle_of};
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_mssql::lock_escalations::{
    self as owner, BulkWrite, EscalationIndex, EscalationRead, LockEscalationsDiagnosis, ParentForeignKey, TableReading,
};

const ID: &str = "lock-escalations";

pub fn lock_escalations_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.lock_escalations.info.title"),
        category: Category::Indexes,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.lock_escalations.info.description"),
    })
}

check!(
    LockEscalationsCheck: lock_escalations_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::INDEX_CONTENTION)],
);

fn read_candidates(
    snapshot: &Snapshot,
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
    schema: &str,
    table: &str,
) -> Vec<(usize, Option<owner::ReadLockEvidence>)> {
    let target = crate::analysis::support::table_target(snapshot, schema, table);
    check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans))
        .filter(|row| {
            !check_monitoring_query(row.query, row.plan, access.profile())
                && culprit_model::sql::read_destination_for_grammar(&row.query.text, access.profile().grammar())
                    .is_some()
        })
        .map(|row| {
            let plan = row.plan.and_then(|input| {
                let wire = input.wire();
                Some((wire.portable(), wire.mssql_facts()?))
            });
            (row.position, owner::read_lock_evidence(&target, &row.query.text, plan))
        })
        .collect()
}

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &culprit_model::SnapshotBase,
) -> LockEscalationsDiagnosis {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let mut tables = std::collections::BTreeSet::new();
    let indexes = snapshot
        .indexes
        .iter()
        .filter_map(|index| {
            let contention = index.contention.as_ref()?;
            if contention.lock_escalations <= 0.0 {
                return None;
            }
            tables.insert((index.schema.as_str(), index.table.as_str()));
            Some(EscalationIndex {
                schema: index.schema.clone(),
                table: index.table.clone(),
                reset: contention.reset.clone(),
                escalations: contention.lock_escalations,
                waits: contention.lock_waits(),
                wait_ms: contention.lock_wait_ms(),
            })
        })
        .collect();
    let before = snapshot.escalations_before.as_ref();
    let counters = snapshot.index_counters();
    let statements = crate::analysis::portable::application_query_positions(source);
    let writes = |schema: &str, table: &str| {
        statements
            .iter()
            .copied()
            .filter(move |position| {
                writes_table_in(&snapshot.queries()[*position], Some(plans), access.grammar(), schema, table)
            })
            .collect::<Vec<_>>()
    };
    let tables = tables
        .into_iter()
        .map(|(schema, table)| {
            let writes_on_table = writes(schema, table)
                .into_iter()
                .map(|position| {
                    let verb =
                        match first_verb(main_statement(&snapshot.queries()[position].text)).map(|(_, verb)| verb) {
                            Some("delete") => BulkWrite::Delete,
                            Some("update") => BulkWrite::Update,
                            _ => BulkWrite::Other,
                        };
                    (position, verb)
                })
                .collect();
            let foreign_keys = enforced_foreign_keys(&snapshot.foreign_keys, &snapshot.constraints)
                .filter(|fk| {
                    fk.schema.eq_ignore_ascii_case(schema)
                        && fk.table.eq_ignore_ascii_case(table)
                        && !crate::analysis::indexes::fk_is_indexed(snapshot, fk)
                })
                .map(|fk| ParentForeignKey {
                    columns: fk.columns.clone(),
                    parent: format!("{}.{}", fk.ref_schema, fk.ref_table),
                    parent_writes: writes(&fk.ref_schema, &fk.ref_table),
                })
                .collect();
            TableReading {
                schema: schema.to_owned(),
                table: table.to_owned(),
                delta: before.and_then(|before| before.since(&counters, schema, table)),
                writes: writes_on_table,
                reads: read_candidates(snapshot, access, plans, schema, table),
                foreign_keys,
            }
        })
        .collect();
    let evidence = EscalationRead {
        earlier: before.map(|earlier| earlier.taken_at.clone()),
        saved_baseline: before
            .and_then(|before| before.reference.as_ref())
            .and_then(|reference| reference.id.as_ref())
            .is_some(),
        minutes: snapshot.options.as_ref().map(|options| options.window_in_minutes()),
        indexes,
        tables,
    };
    LockEscalationsDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), evidence),
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod unindexed_fk_escalation_tests {
    use super::LockEscalationsCheck;
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::{catalog::ForeignKey, time::ResetMarker};
    use culprit_mssql::catalog::index_operations::contention::IndexContention;

    #[test]
    fn child_table_escalation_without_direct_sql_names_unindexed_parent_foreign_key() {
        let mut s: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        s.indexes.retain(|idx| {
            !(idx.schema == "shop"
                && idx.table == "order_items"
                && idx.columns.first().is_some_and(|c| c == "order_id"))
        });
        let target_idx = s.indexes.iter_mut().find(|idx| idx.schema == "shop" && idx.table == "order_items").unwrap();
        target_idx.contention = Some(IndexContention {
            lock_escalations: 12.0,
            row_lock_waits: 40.0,
            row_lock_wait_ms: 8_000.0,
            reset: ResetMarker::Unknown,
            ..Default::default()
        });
        if !s.foreign_keys.iter().any(|fk| fk.table == "order_items" && fk.columns == vec!["order_id".to_string()]) {
            s.foreign_keys.push(ForeignKey {
                name: "fk_order_items_order".into(),
                schema: "shop".into(),
                table: "order_items".into(),
                columns: vec!["order_id".into()],
                ref_schema: "shop".into(),
                ref_table: "orders".into(),
                ref_columns: vec!["id".into()],
                delete_rule: None,
            });
        }
        if let Some(w) = &mut s.workload {
            w.queries.retain(|q| !q.text.contains("order_items"));
            if let Some(q) = w.queries.first_mut() {
                q.text = "DELETE FROM shop.orders WHERE created_at < @cutoff".into();
                q.rows = Some(2_500.0);
                q.executions = 1.0;
            }
        }
        let findings = crate::analysis::checks::test_kit_run(&LockEscalationsCheck, &s);
        let finding = findings.iter().find(|f| f.id == "lock-escalations:shop.order_items").unwrap();
        assert!(finding.summary.contains("order_id"), "{}", finding.summary);
        assert!(finding.summary.contains("shop.orders"), "{}", finding.summary);
        assert!(!finding.queries.is_empty());
    }
}

#[cfg(test)]
mod read_lock_tests {
    use super::{EngineAccess, owner::ReadLockEvidence, read_candidates};
    use crate::SnapshotDraft as Snapshot;

    #[test]
    fn prefetch_must_belong_to_the_nested_loop_feeding_the_selected_lookup() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.truncate(1);
        queries[0].text = "SELECT id FROM shop.orders".into();
        queries[0].plans.clear();
        queries[0].plan_history = None;

        for (flag, note, lookup, expected) in [
            ("", r#"<!-- WithUnorderedPrefetch="1" -->"#, "orders", false),
            (r#"WithUnorderedPrefetch="1""#, "", "customers", false),
            (r#"WithOrderedPrefetch="false""#, "", "orders", false),
            (r#"WithOrderedPrefetch="1" WithUnorderedPrefetch="1""#, "", "orders", false),
            (r#"WithOrderedPrefetch="1" WithUnorderedPrefetch="unknown""#, "", "orders", false),
            (r#"WithOrderedPrefetch="true""#, "", "orders", true),
            (r#"WithUnorderedPrefetch="1""#, "", "orders", true),
        ] {
            let xml = format!(
                r#"<ShowPlanXML><BatchSequence><Batch><Statements>
                <StmtSimple StatementText="SELECT id FROM shop.orders" StatementSubTreeCost="1">
                <QueryPlan>{note}<RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join">
                    <NestedLoops {flag}>
                        <RelOp NodeId="1" PhysicalOp="Index Seek"><IndexScan>
                            <Object Schema="[shop]" Table="[orders]" Index="[ix_orders]"/>
                        </IndexScan></RelOp>
                        <RelOp NodeId="2" PhysicalOp="Clustered Index Seek"><IndexScan Lookup="1">
                            <Object Schema="[shop]" Table="[{lookup}]" Index="[pk]"/>
                        </IndexScan></RelOp>
                    </NestedLoops>
                </RelOp></QueryPlan></StmtSimple>
            </Statements></Batch></BatchSequence></ShowPlanXML>"#
            );
            let mut plan = crate::analysis::mssql_plan_capture::parse(&xml).unwrap();
            if expected {
                use culprit_model::plan::NativePlanFacts;
                use culprit_portable_roster::BuiltinPlanExt;
                crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.raw = None);
                plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
                let mut facts = plan.mssql_facts().unwrap().clone();
                assert_eq!(facts.prefetched_lookups, [(0, 2)].into());
                facts.prefetched_lookups.insert(0, 1);
                assert!(facts.validate(plan.portable()).is_err());
                facts.prefetched_lookups.insert(0, 2);
                facts.rekey_nodes(&[(0, 7), (2, 9)].into()).unwrap();
                assert_eq!(facts.prefetched_lookups, [(7, 9)].into());
                facts.rekey_nodes(&[(7, 11)].into()).unwrap();
                assert!(facts.is_empty());
            }
            snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
            let rows = read_candidates(&snapshot, EngineAccess::admitted(owner), plans, "shop", "orders");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].1 == Some(ReadLockEvidence::Prefetch), expected, "{flag} {note} {lookup}");
            for versioned in [None, Some(false), Some(true)] {
                assert_eq!(
                    rows[0].1.is_some_and(|proof| proof.retains_locks(versioned)),
                    expected && versioned == Some(false),
                    "{flag} {note} {lookup} {versioned:?}"
                );
            }
        }
    }

    #[test]
    fn only_a_locking_hint_on_the_escalating_table_can_explain_held_read_locks() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        let mut query = queries[0].clone();
        query.plan = None;
        query.plans.clear();
        query.plan_history = None;
        queries.clear();
        let statements = [
            ("SELECT id FROM shop.customers WITH (HOLDLOCK)", false),
            ("SELECT id FROM shop.orders WITH (ROWLOCK, UPDLOCK)", true),
            ("SELECT TOP (1) [XLOCK] FROM shop.orders", false),
            ("SELECT 'HOLDLOCK' FROM shop.orders", false),
            ("SELECT id FROM shop.orders -- SERIALIZABLE", false),
            ("SELECT id FROM shop.orders /* UPDLOCK */", false),
            ("SELECT o.id FROM shop.orders o JOIN shop.customers c WITH (HOLDLOCK) ON o.customer_id=c.id", false),
            ("SELECT id FROM [shop].[orders] AS o WITH (HOLDLOCK)", true),
        ];
        for (text, _) in statements {
            query.text = text.to_owned();
            queries.push(query.clone());
        }
        let candidates = read_candidates(&snapshot, EngineAccess::admitted(owner), plans, "shop", "orders");
        let positions = candidates.iter().map(|(position, _)| *position).collect::<Vec<_>>();
        assert_eq!(positions, (1..statements.len()).collect::<Vec<_>>());
        for (position, proof) in candidates {
            let (statement, expected) = statements[position];
            assert_eq!(proof == Some(ReadLockEvidence::Hint), expected, "{statement}");
            for versioned in [None, Some(false), Some(true)] {
                assert_eq!(proof.is_some_and(|proof| proof.retains_locks(versioned)), expected, "{statement}");
            }
        }
    }
}
