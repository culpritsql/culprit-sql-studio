//! What a paged read sends: the context of the server, the digest layout where it needs one, then its sources in order.
use super::{Recipe, digest_texts::MAX_TEXT_BYTES, folded_tables::FoldedTables, table_list, unopened};
use crate::{
    catalog::{HeldTables, WARNINGS_SQL},
    digest_history::{DigestList, DigestOverview, LEADING_PLACES, LeastWork},
    digest_text, instance,
    prepared_runs::PreparedLook,
    reads::{
        SnapshotRead,
        capture::recipes::Server,
        native::{operational::Way, statements::Layout},
    },
    workload,
};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

pub(in crate::reads::capture) fn statements<R: SnapshotRead>(server: Server<'_>) -> Result<Vec<String>> {
    let (recipes, budget) = (R::RECIPES, (R::RECIPE.limit)(&CollectionBudget::upper_limits()));
    let mut statements =
        vec![instance::connection_context_sql(), server.started_member(), crate::grants::SHOW_GRANTS_SQL.into()];
    let layout = Layout::known();
    let mut lists = vec![];
    if let Some(recipe) = recipes.iter().find(|recipe| recipe.reads_digests()) {
        let columns = &layout.columns;
        statements.extend([workload::DIGEST_COLUMNS_QUERY, workload::STATEMENT_CONSUMERS_SQL].map(Into::into));
        statements.push(DigestOverview::sql(columns));
        if *recipe == Recipe::Statements && !digest_text::has_what_clients_prepared(server.flavor, server.version) {
            statements.push(PreparedLook::sql(server.flavor));
        }
        let places = recipe.places(&budget);
        lists.push((DigestList::Every, places + 1));
        if server.flavor.has_window_functions(server.version) {
            statements.push(LeastWork::sql(columns, places));
            lists.push((DigestList::Above(LeastWork::DECLARED), places));
            if *recipe == Recipe::Statements {
                lists.push((DigestList::AboveEarlier(LeastWork::DECLARED), places));
            }
        } else {
            lists.push((DigestList::Longest, places));
        }
    }
    for recipe in recipes.iter().filter(|recipe| recipe.exists_on(server.flavor, server.version)) {
        let send = |digests, held, way| recipe.query(server.flavor, server.version, digests, held, way, &budget);
        let both: &[HeldTables] = if recipe.leaves_out_held(server.flavor, server.version) {
            &HeldTables::ALL
        } else {
            &HeldTables::ALL[..1]
        };
        let limit = budget.max_snapshot_rows as usize;
        if recipe.column_of_folded_tables().is_some() {
            statements.push(FoldedTables::declared(limit));
        }
        if let Some(kind) = recipe.list_in_parts(server.flavor) {
            for held in both {
                statements.extend(table_list::declared(kind, server.flavor, server.version, limit, *held));
            }
        } else if recipe.reads_digests() {
            for (list, limit) in &lists {
                statements.push(send(Some((&layout, list, *limit)), HeldTables::LeftOut, Way::Usual)?);
            }
        } else {
            for held in both {
                for way in recipe.ways(server.flavor, server.version) {
                    statements.push(send(None, *held, way)?);
                }
            }
        }
        if *recipe == Recipe::Statements {
            statements.push(layout.texts_query(LEADING_PLACES.iter().sum(), MAX_TEXT_BYTES));
        }
        if matches!(recipe, Recipe::Catalog(_)) && unopened::only_warns(server.flavor, server.version) {
            statements.push(WARNINGS_SQL.into());
        }
    }
    Ok(statements)
}
