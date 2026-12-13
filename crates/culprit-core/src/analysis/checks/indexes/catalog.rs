//! Bind portable catalog decisions to the scan's exact rows and admitted SQL writer.
use super::{IndexCatalogRows, Snapshot, index_write_cost};
use culprit_check_kit::index_remedy::{self, IndexFix, IndexShape};
use culprit_checks::indexes::filter_groups::ScanCatalog;
use culprit_checks::indexes::wording::NewIndexAdvice;
use culprit_model::engine_access::EngineAccess;
use culprit_model::workload::{QueryStat, Workload};

pub(crate) fn serving_index(
    snapshot: &Snapshot,
    shape: IndexShape<'_>,
    access: EngineAccess,
) -> Option<(usize, Vec<String>)> {
    let catalog = IndexCatalogRows::from_snapshot(snapshot);
    index_remedy::serving_index(&catalog.remedy_indexes(shape, access.grammar(), &[]), shape)
}

pub(crate) fn table_gone<P, C, V, W>(
    snapshot: &Snapshot,
    table: &str,
    workload: Option<&Workload<P, C, V, W>>,
    statements: &[&QueryStat<P, C, V, W>],
) -> bool {
    culprit_checks::indexes::table_gone(table, snapshot.tables.iter().map(|t| t.name.as_str()), || {
        let complete = workload.is_some_and(|w| culprit_check_kit::evidence::complete_workload(w, &snapshot.sources));
        !statements.is_empty()
            && statements.iter().all(|q| culprit_check_kit::evidence::query_is_history(workload, q, complete))
    })
}

pub(crate) fn fix<P, C, V, W>(
    snapshot: &Snapshot,
    shape: IndexShape<'_>,
    workload: Option<&Workload<P, C, V, W>>,
    linked: &[&QueryStat<P, C, V, W>],
    access: EngineAccess,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> IndexFix {
    let Ok(server) = culprit_model::ResolvedServer::open(&snapshot.server, access.resolved()) else {
        return IndexFix {
            fix: culprit_model::Fix {
                summary: culprit_model::t!("view.plan_advice.index.definitions_unavailable"),
                sql: None,
                cost: None,
            },
            widens: None,
            rebuilt_row: None,
        };
    };
    let statements: Vec<_> = linked.iter().map(|q| (q.id.as_str(), q.text.as_str())).collect();
    let catalog = IndexCatalogRows::from_snapshot(snapshot);
    let indexes = catalog.remedy_indexes(shape, access.grammar(), &statements);
    index_remedy::choose_fix(
        &indexes,
        shape,
        linked.len(),
        |definition, include| policies.modify_existing_index(&snapshot.server, access.resolved(), definition, include),
        |keys, include, summary| {
            if table_gone(snapshot, shape.table, workload, linked) {
                return NewIndexAdvice::missing_table(&format!("{}.{}", shape.schema, shape.table));
            }
            NewIndexAdvice::observe(
                server,
                policies,
                catalog.target(shape.schema, shape.table),
                keys,
                include,
                index_write_cost(snapshot, access, shape.schema, shape.table),
            )
            .fix(summary)
        },
    )
}
