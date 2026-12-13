use super::{admit_explanation, t};
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<Box<crate::StatementWorkReport>> {
    let captured = snapshot.statement_work()?;
    let source = captured.source.clone();
    let same_database = captured.context.as_deref().is_none_or(|context| {
        context.target.database().is_some_and(|database| {
            database.engine == snapshot.server.engine.clone()
                && database.database == snapshot.server.database
                && snapshot.identity.as_ref().is_none_or(|identity| identity.comparison(database).allows_comparison())
        })
    });
    let result = if same_database {
        crate::analysis::statement_work::explain_in(captured, true, access).map(Box::new)
    } else {
        Err(culprit_model::error::Error::invalid(t!("view.statement_work.invalid")))
    };
    admit_explanation(snapshot, source, culprit_model::message!("view.statement_work.invalid"), result)
}

#[cfg(test)]
mod tests;
