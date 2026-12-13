//! Keep the page observation on its acquired session.
use crate::SourceReadMetrics;
use crate::activity::ActivityReader;
use crate::conn::Pool;
use crate::read::NativeRead;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::pages;
use culprit_mssql_knowledge::request_work::page_waits::capture::{PagePopulation, PagePopulationRead};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type PagePopulationCapture = Box<dyn NativeFrozenCapture<Frame = PagePopulationRead, Work = SourceReadMetrics>>;
use crate::read::ReadSession;
pub(crate) fn open(
    pool: Arc<Pool>,
    population: PagePopulation,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<PagePopulationCapture> {
    let bounded = ReadSession::budget_including_setup(budget, pages::population_budget(&population, budget));
    let reader = super::held::open(pool, budget, bounded, host, port, profile)?;
    Ok(from_reader(reader, population))
}
pub(crate) fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    population: PagePopulation,
) -> PagePopulationCapture {
    Box::new(super::held::Reader::new(reader, population))
}
