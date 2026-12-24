//! What a paged read sends: the context of the server, the digest layout where it needs one, then its sources in order.
use super::Recipe;
use crate::{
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
    statements.extend(visibility(&recipes, server));
    let layout = recipes.iter().any(|recipe| recipe.reads_digests()).then(Layout::known);
    if layout.is_some() {
        statements.extend(
            [workload::DIGEST_COLUMNS_QUERY, workload::STATEMENT_CONSUMERS_SQL, workload::OVERFLOW_CALLS_SQL]
                .map(Into::into),
        );
    }
    for recipe in recipes.iter().filter(|recipe| recipe.exists_on(server.flavor, server.version)) {
        statements.push(recipe.query(server.flavor, server.version, layout.as_ref(), &budget)?);
    }
    Ok(statements)
}

/// Which instance answers matters to only some datasets, and a small budget or a refused uptime leaves it unknown.
fn visibility(recipes: &[Recipe], server: Server<'_>) -> Vec<String> {
    let unowned = instance::visibility_sql("NULL", false);
    let owned = instance::visibility_sql(server.member(), false);
    match recipes {
        [Recipe::Settings] if server.profiled => vec![server.started(), owned],
        [Recipe::Operational(Kind::Status), ..] => vec![owned],
        [Recipe::Replication | Recipe::Statements | Recipe::Definitions] if server.configuration().is_some() => {
            vec![unowned, instance::UPTIME_SHOW_SQL.into(), instance::visibility_sql(server.member(), true), owned]
        }
        _ => vec![unowned],
    }
}
