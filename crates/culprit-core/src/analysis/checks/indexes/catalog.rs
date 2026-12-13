//! Bind portable catalog decisions to the scan's exact rows and admitted SQL writer.
use super::{NewIndexAdvice, Snapshot};
use culprit_check_kit::index_remedy::ExistingIndexAdvice;
use culprit_check_kit::index_remedy::{self, CatalogIndex, FilterEvidence, IndexFix, IndexShape};
use culprit_model::engine_access::EngineAccess;
use culprit_model::workload::{QueryStat, Workload};

fn catalog<'a>(
    snapshot: &'a Snapshot,
    shape: IndexShape<'_>,
    linked: &[(&str, &str)],
    access: EngineAccess,
) -> Vec<CatalogIndex<'a>> {
    snapshot
        .indexes
        .iter()
        .enumerate()
        .filter(|(_, row)| shape.targets(&row.schema, &row.table))
        .map(|(row, index)| CatalogIndex {
            row,
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            keys: index.key_names(),
            include: &index.include,
            filter: FilterEvidence::from_queries(
                access.grammar(),
                &index.table,
                index.filter.as_deref(),
                index.filter_facts.as_ref(),
                linked,
            ),
            equality_usable: index.key_layout().can_seek(shape.equality),
            is_disabled: index.is_disabled,
            is_clustered: index.is_clustered,
            is_primary_key: index.is_primary_key,
            is_unique: index.is_unique,
        })
        .collect()
}

pub(crate) fn serving_index(
    snapshot: &Snapshot,
    shape: IndexShape<'_>,
    access: EngineAccess,
) -> Option<(usize, Vec<String>)> {
    index_remedy::serving_index(&catalog(snapshot, shape, &[], access), shape)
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
    let statements: Vec<_> = linked.iter().map(|q| (q.id.as_str(), q.text.as_str())).collect();
    let indexes = catalog(snapshot, shape, &statements, access);
    let assess = |row: usize, include: &[String]| {
        policies.modify_existing_index(&snapshot.server, access.resolved(), &snapshot.indexes[row].base, include)
    };
    index_remedy::choose_fix(
        &indexes,
        shape,
        linked.len(),
        |row, include| matches!(assess(row, include), ExistingIndexAdvice::Applicable(_)),
        |row, include| assess(row, include).into_fix(),
        |keys, include, summary| {
            let gone = table_gone(snapshot, shape.table, workload, linked);
            NewIndexAdvice::for_catalog(snapshot, access, shape.schema, shape.table, gone)
                .word(None, keys, include, summary)
        },
    )
}
