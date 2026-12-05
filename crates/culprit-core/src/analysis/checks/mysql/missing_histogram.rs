//! Bind the histogram owner's typed plan evidence to this admitted acquisition.

use crate::analysis::checks::signals::*;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{Contributed, Scan};
use culprit_mysql_knowledge::histograms::{HistogramDiagnosis, HistogramQuery, HistogramStep};

pub fn missing_histogram_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse("missing-histogram").expect("declared check ID"),
        title: t!("check.missing_histogram.info.title"),
        category: Category::Maintenance,
        engines: vec![crate::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.missing_histogram.info.description"),
    })
}

check!(
    MissingHistogramCheck: missing_histogram_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Histograms)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &crate::SnapshotBase) -> HistogramDiagnosis {
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let evidence = histogram_queries(source.wire(), access, plans);
    HistogramDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), evidence),
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn histogram_queries(snapshot: &Snapshot, access: EngineAccess, plans: crate::CheckPlans<'_>) -> Vec<HistogramQuery> {
    let queries = snapshot.queries();
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let plan = check_query_plan(query, Some(plans))?.wire();
            let position = queries.iter().position(|row| std::ptr::eq(row, query))?;
            Some(HistogramQuery {
                id: query.id.clone(),
                position,
                total_time_ms: query.total_time_ms,
                steps: histogram_steps(snapshot, query, plan),
            })
        })
        .collect()
}

fn node_table(object: &str) -> &str {
    object.rsplit('.').next().unwrap_or(object).trim_matches(|character| matches!(character, '`' | '"' | '[' | ']'))
}

fn histogram_steps(snapshot: &Snapshot, query: &QueryStat, plan: &crate::Plan) -> Vec<HistogramStep> {
    let nodes = plan.nodes();
    let tables: std::collections::BTreeSet<_> = nodes
        .iter()
        .filter_map(|node| node.object.as_deref())
        .map(|object| node_table(object).to_ascii_lowercase())
        .collect();
    let lower = query.text.to_ascii_lowercase().replace('`', "");
    let ordering_clauses = ["order by", "group by"]
        .iter()
        .filter_map(|clause| lower.rfind(clause).map(|start| &lower[start..]))
        .collect::<Vec<_>>();
    nodes
        .into_iter()
        .filter_map(|node| {
            let object = node_table(node.object.as_deref()?);
            let table = snapshot.tables.iter().find(|table| table.name.eq_ignore_ascii_case(object))?;
            let predicate =
                node.predicate.as_deref()?.replace('`', "").replace("TIMESTAMP'", "'").replace("DATE'", "'");
            let columns = predicate_columns(&predicate);
            let facts = node.facts();
            let ordering_columns = snapshot
                .indexes
                .iter()
                .filter(|index| index.table.eq_ignore_ascii_case(object))
                .filter_map(|index| index.key_names().first().map(|name| (*name).to_owned()))
                .filter(|column| ordering_clauses.iter().any(|text| mentions_word(text, &column.to_ascii_lowercase())))
                .collect();
            Some(HistogramStep {
                table: table.name.clone(),
                schema: table.schema.clone(),
                rows: table.rows,
                predicate_columns: columns.equality.into_iter().chain(columns.range).collect(),
                index_key_parts: facts.used_key_parts.clone(),
                estimated_filtered_percent: facts.estimated_filtered_percent,
                conditions: culprit_plans::insights::condition_count(&predicate),
                one_table_scan: tables.len() == 1 && node.kind == crate::NodeKind::Scan,
                has_possible_key: !facts.possible_index_names.is_empty(),
                ordering_columns,
            })
        })
        .collect()
}

#[cfg(test)]
#[test]
fn refused_plan_neither_supplies_histogram_evidence_nor_takes_a_slot() {
    let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MYSQL);
    snapshot.histograms = Some(Vec::new());
    let table = snapshot.tables.iter().find(|t| t.rows.unwrap_or_default() >= 1_000.0).unwrap().qualified();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {table} WHERE shipped = ?");
    let plan = query.plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some(table);
        plan.root.kind = crate::NodeKind::Seek;
        plan.root.children.clear();
        plan.root.predicate = Some("shipped = 1".into());
        plan.root.facts_mut().estimated_filtered_percent = Some(10.0);
        plan.root.facts_mut().used_key_parts.clear();
    });
    let mut excluded = query.clone();
    excluded.id = "excluded".into();
    excluded.total_time_ms = 100_000.0;
    let foreign = excluded.plan.as_mut().unwrap();
    *foreign = crate::analysis::plan_fixture::for_owner(foreign, culprit_core::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(foreign, |foreign| {
        foreign.root.predicate = Some("refunded = 1".into());
    });

    let mut filler = query.clone();
    crate::analysis::plan_fixture::edit(filler.plan.as_mut().unwrap(), |plan| plan.root.predicate = None);
    filler.total_time_ms = 50_000.0;
    query.id = "last-admitted".into();
    query.total_time_ms = 10_000.0;
    *queries = vec![excluded];
    queries.extend((0..19).map(|i| {
        let mut filler = filler.clone();
        filler.id = format!("filler-{i}");
        filler
    }));
    queries.push(query);
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MYSQL]).unwrap();
    let access = EngineAccess::admitted(roster.require(&crate::engine_ids::MYSQL).unwrap());
    let readings = histogram_queries(&snapshot, access, crate::CheckEngines::Admitted(&roster).plans());
    assert_eq!(readings.len(), 20);
    assert!(!readings.iter().any(|reading| reading.id == "excluded"));
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.remove(0);
    let findings = crate::analysis::checks::test_kit_run(&MissingHistogramCheck, &snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].queries[0].id, "last-admitted");
}
