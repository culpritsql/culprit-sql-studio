//! What was read from the whole database after an incident: its log rate components, or what was compiled lately. No
//! query is selected after a compile wait, because the waiting one has no plan yet.
use crate::{facts::MssqlFact, telemetry::source_read::VerifiedRead};
use culprit_model::error::Result;
use culprit_mssql::{
    query_store::compilation::MssqlQueryCompilation, resources::hyperscale_log_components::HyperscaleLogComponent,
    source_read::log_rate::LogRateAnswer, source_read::recent_compilations::RecentCompilationsAnswer,
};

pub(super) fn component(fact: &MssqlFact) -> Option<&HyperscaleLogComponent> {
    if let MssqlFact::HyperscaleLogComponent(point) = fact { Some(point) } else { None }
}

pub(super) fn compilation(fact: &MssqlFact) -> Option<&MssqlQueryCompilation> {
    if let MssqlFact::MssqlQueryCompilation(point) = fact { Some(point) } else { None }
}

pub(super) fn log_rate(read: VerifiedRead<'_>) -> Result<LogRateAnswer> {
    let components = read.facts(component).collect::<Vec<_>>();
    LogRateAnswer::from_components(read.receipts, components)
}

pub(super) fn recent_compilations(read: VerifiedRead<'_>) -> Result<RecentCompilationsAnswer> {
    let queries = read.facts(compilation).collect::<Vec<_>>();
    RecentCompilationsAnswer::from_compilations(read.receipts, queries)
}
