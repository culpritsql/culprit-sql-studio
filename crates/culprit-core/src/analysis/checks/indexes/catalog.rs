//! Bind portable catalog decisions to the scan's exact rows and admitted SQL writer.
use super::{IndexCatalogRows, Snapshot, index_write_cost};
use culprit_check_kit::index_remedy::{IndexFix, IndexShape};
use culprit_model::engine_access::EngineAccess;
use culprit_model::workload::{QueryStat, Workload};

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
    let catalog = IndexCatalogRows::from_snapshot(snapshot);
    culprit_checks::indexes::remedy::choose(&catalog, server, policies, shape, linked, || {
        (!table_gone(snapshot, shape.table, workload, linked)).then(|| {
            (catalog.target(shape.schema, shape.table), index_write_cost(snapshot, access, shape.schema, shape.table))
        })
    })
}
