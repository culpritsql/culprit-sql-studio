//! The engines that count something about a statement which no other engine does.

use crate::NativeStatementRetries;
#[cfg(engine_answers = "retries")]
use culprit_check_kit::own_statement_counts::OwnStatementCounts;
use culprit_model::{EngineId, Metric};
use culprit_protocol::StatementPoint;
use std::sync::LazyLock;

type Count = Box<dyn Fn(&StatementPoint<'_>) -> Option<(NativeStatementRetries, Vec<Metric>)> + Send + Sync>;

/// `None` for an engine that counts nothing of its own, and for a statement without such counts.
pub(crate) fn retries(engine: &EngineId, point: &StatementPoint<'_>) -> Option<(NativeStatementRetries, Vec<Metric>)> {
    let (_, count) = counting().iter().find(|(one, _)| one == engine)?;
    count(point)
}

fn counting() -> &'static [(EngineId, Count)] {
    static ENGINES: LazyLock<Vec<(EngineId, Count)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(retries, [NativeStatementRetries], counter).into());
    &ENGINES
}

#[cfg(engine_answers = "retries")]
fn counter<Own: OwnStatementCounts + 'static>(
    engine: EngineId,
    kept: fn(Box<Own>) -> NativeStatementRetries,
) -> (EngineId, Count) {
    let count = move |point: &StatementPoint<'_>| {
        let own = Own::counted(point)?;
        let metrics = own.metrics();
        Some((kept(Box::new(own)), metrics))
    };
    (engine, Box::new(count))
}

#[cfg(test)]
mod tests {
    use culprit_portable_roster::engine_ids::YUGABYTE;

    #[test]
    fn only_yugabytedb_counts_the_retries_inside_its_statements() {
        let engines: Vec<_> = super::counting().iter().map(|(engine, _)| engine.clone()).collect();
        assert_eq!(engines, [YUGABYTE]);
    }
}
