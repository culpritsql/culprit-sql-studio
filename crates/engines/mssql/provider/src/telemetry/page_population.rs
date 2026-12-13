//! Read ordinary, paired and focused page populations on the held native reader.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions, page_targets::PageWaitGuard},
    conn::Pool,
    read::{NativeRead, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::page_waits::capture::{PagePopulation, PagePopulationRead};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;
pub type PagePopulationCapture = Box<dyn NativeFrozenCapture<Frame = PagePopulationRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    population: PagePopulation,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<PagePopulationCapture> {
    let bounded = match population {
        PagePopulation::Focused { .. } => super::page_waits::focused_budget(budget),
        _ => super::page_waits::bounded_budget(budget),
    };
    let options = ReadOptions { budget: bounded, identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *budget {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(from_reader(reader, population))
}
pub(crate) fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    population: PagePopulation,
) -> PagePopulationCapture {
    Box::new(PopulationReader { reader, population, guard: None })
}

struct PopulationReader<R> {
    reader: ActivityReader<R>,
    population: PagePopulation,
    guard: Option<PageWaitGuard>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for PopulationReader<R> {
    type Work = SourceReadMetrics;
    type Frame = PagePopulationRead;
    async fn observe(&mut self) -> Result<PagePopulationRead> {
        let (captured, check) = match &self.population {
            PagePopulation::Database => (self.reader.capture_page_wait_targets().await?, None),
            PagePopulation::SharedTempdb(resource) => {
                (self.reader.capture_shared_tempdb_page_wait_targets(resource).await?, None)
            }
            PagePopulation::Paired { original, requests } => {
                (self.reader.capture_paired_page_wait_targets(original, requests).await?, None)
            }
            PagePopulation::Focused { lookup, shared } => {
                let (read, check) = self
                    .reader
                    .read_page_wait_focus(lookup, shared.as_ref().map(|(resource, partition)| (resource, partition)))
                    .await?;
                (read, Some(check))
            }
        };
        let (read, guard) = captured.into_population(check)?;
        self.guard = Some(guard);
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.reader.verify_page_wait_context(self.guard.as_ref().ok_or_else(invalid_data)?).await
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}
