//! Only publish SQL Server Agent inventory once its original session has settled.
use crate::agent_jobs::capture::AgentInventory;
use crate::agent_jobs::reads::{ReadSubject, bounded_budget, capture};
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::{Coverage, Result, i18n::Message};
use culprit_protocol::CollectionBudget;
pub async fn collect(sessions: &impl crate::scan::ScanSessions) -> (Option<AgentInventory>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut io = sessions.open(budget.clone());
    let (host, port) = sessions.endpoint();
    collect_from(&mut io, &budget, host, port).await
}
pub async fn collect_from<R: SqlServerSession>(
    io: &mut R,
    budget: &CollectionBudget,
    host: &str,
    port: u16,
) -> (Option<AgentInventory>, Coverage) {
    let result = capture(io, ReadSubject::Connected, budget, host, port).await;
    let result = crate::session::finish(io, result).await;
    match result.and_then(|read| source_coverage(&read).map(|coverage| (read, coverage))) {
        Ok((read, coverage)) => (Some(read), coverage),
        Err(error) => {
            let mut coverage = Coverage::default();
            for source in SOURCES {
                coverage.source_failed(source, &error);
            }
            (None, coverage)
        }
    }
}
const SOURCES: [&culprit_model::Source; 4] = [
    &crate::sources::AGENT_JOBS,
    &crate::sources::AGENT_STEPS,
    &crate::sources::AGENT_HISTORY,
    &crate::sources::AGENT_CONTEXT,
];
fn source_coverage(read: &AgentInventory) -> Result<Coverage> {
    let mapped = read
        .sources
        .iter()
        .map(|outcome| {
            SOURCES
                .into_iter()
                .find(|source| source.name == outcome.source)
                .map(|source| (source, outcome))
                .ok_or_else(invalid_data)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut coverage = Coverage::default();
    for (source, outcome) in mapped {
        match outcome.state {
            culprit_model::SourceState::Collected
            | culprit_model::SourceState::Empty
            | culprit_model::SourceState::NotApplicable => coverage.recorded(source, outcome.state, None),
            _ => {
                let gap = culprit_model::message!("view.mssql_agent_jobs.source.gap");
                let said = [gap].into_iter().chain(outcome.missing_rows_message()).collect();
                coverage.recorded(source, outcome.state, Message::paragraph(said));
            }
        }
    }
    Ok(coverage)
}
