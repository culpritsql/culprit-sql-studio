//! Read ordinary and paired page-task populations on the held native reader.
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
    let options = ReadOptions { budget: super::page_waits::bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *budget {
            return Err(invalid_data());
        }
        ActivityReader::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        ActivityReader::open_collection(pool, options, host, port)?
    };
    Ok(from_reader(reader, population))
}
pub(super) fn from_reader<R: NativeRead + 'static>(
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
        let captured = match &self.population {
            PagePopulation::Database => self.reader.capture_page_wait_targets().await?,
            PagePopulation::SharedTempdb(resource) => {
                self.reader.capture_shared_tempdb_page_wait_targets(resource).await?
            }
            PagePopulation::Paired { original, requests } => {
                self.reader.capture_paired_page_wait_targets(original, requests).await?
            }
        };
        let (read, guard) = captured.into_population()?;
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
        self.reader.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}
