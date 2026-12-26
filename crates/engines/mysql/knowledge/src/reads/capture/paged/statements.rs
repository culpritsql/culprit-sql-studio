//! What a paged read sends: the context of the server, the digest layout where it needs one, then its sources in order.
use super::{Recipe, table_list};
use crate::{
    digest_history::{DigestList, DigestOverview, LeastWork},
    instance,
    read_request::{ReadDeclaration, ReadKind},
    reads::{
        capture::recipes::Server,
        native::{self, operational::Kind, statements::Layout},
    },
    workload,
};
use culprit_model::Result;

pub(in crate::reads::capture) fn declared(read: &ReadDeclaration, server: Server<'_>) -> Result<Vec<String>> {
    let ReadKind::Snapshot(kind) = read.kind else { return Err(native::invalid()) };
    let (recipes, budget) = (kind.recipes(), read.budget());
    let mut statements = vec![instance::connection_context_sql()];
    statements.extend(visibility(read, &recipes, server));
    if recipes.iter().any(|recipe| matches!(recipe, Recipe::Catalog(_))) {
        statements.push(crate::grants::SHOW_GRANTS_SQL.into());
    }
    let layout = Layout::known();
    let mut lists = vec![];
    if let Some(recipe) = recipes.iter().find(|recipe| recipe.reads_digests()) {
        let columns = &layout.columns;
        statements.extend([workload::DIGEST_COLUMNS_QUERY, workload::STATEMENT_CONSUMERS_SQL].map(Into::into));
        statements.push(DigestOverview::sql(columns));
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
        let send = |digests| recipe.query(server.flavor, server.version, digests, &budget);
        if let Some(kind) = recipe.list_in_parts() {
            let limit = budget.max_snapshot_rows as usize;
            statements.extend(table_list::declared(kind, server.flavor, server.version, limit));
        } else if recipe.reads_digests() {
            for (list, limit) in &lists {
                statements.push(send(Some((&layout, list, *limit)))?);
            }
        } else {
            statements.push(send(None)?);
        }
    }
    Ok(statements)
}

/// Which instance answers matters to only some datasets, and a small budget or a refused uptime leaves it unknown.
/// A guard holds the instance for the whole read, so a read with one always names it.
fn visibility(read: &ReadDeclaration, recipes: &[Recipe], server: Server<'_>) -> Vec<String> {
    let unowned = instance::visibility_sql("NULL", false);
    let owned = instance::visibility_sql(server.member(), false);
    match recipes {
        _ if server.profiled && read.is_guarded() => vec![server.started(), owned],
        [Recipe::Operational(Kind::Status), ..] => vec![owned],
        [Recipe::Replication | Recipe::Statements | Recipe::Definitions] if server.configuration().is_some() => {
            vec![unowned, instance::UPTIME_SHOW_SQL.into(), instance::visibility_sql(server.member(), true), owned]
        }
        _ => vec![unowned],
    }
}
