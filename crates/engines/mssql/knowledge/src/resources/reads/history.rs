//! One shared resource-history window, inventory and decoder for snapshots and exports.
pub mod capture;
use crate::activity::reads::IdentityDetail;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::PlainSubject;
use crate::local_source::{self, Detail};
use crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
use crate::read_sources::resources::{POOL_RESOURCES, RESOURCES};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::resources::database_history as sample;
use crate::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE;
use crate::resources::reads::sql;
use crate::rights;
use crate::row::NativeRow;
use crate::row::{invalid_data, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::UtcPredicate;
use chrono::{DateTime, Utc};
use culprit_model::resources::DataIoAccounting;
use culprit_model::time::canonical_time;
use culprit_model::{Result, SharedResourceKind, UtcInstant};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod inventory;
pub mod managed_instance;
pub mod pool;
pub use inventory::Inventory;
pub use sample::{Metric, SAMPLE_PERIOD_MS, Sample};
pub const MAX_RETAINED_SAMPLES: u32 = 10_000;

/// What an Azure SQL database used, one sample every 15 seconds.
pub struct ResourceHistory;
/// What an elastic pool used, all of its databases together.
pub struct PoolResourceHistory;

impl DeclaredRecipe for ResourceHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.resource-history"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureHistory]),
            statements: |_, _| {
                Ok(vec![
                    // A readable member proves itself too, because its history says nothing about who read it.
                    local_source::query(IdentityDetail::AzureDatabase, Detail::Authority),
                    sql::DATABASE.inventory(),
                    sql::DATABASE.windowed(),
                ])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::primary(), fixture::readable_member::recorded()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "key": "log-write", "limit_basis": "database-limit", "value": 90.0 })
    }
}

impl OwnRead for ResourceHistory {
    // Approximately an hour, after a failover only what came since.
    const SELECTS: Selects = Selects::ResourceHistory { keeps_seconds: 3_600 };
    const SOURCES: &'static [&'static str] = &[RESOURCES.id, MSSQL_READABLE_RESOURCE_HISTORY_SOURCE];
    const READER: Reader = Reader::ResourceHistory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl DeclaredRecipe for PoolResourceHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.pool-resource-history"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Pool)],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::POOL_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::PoolHistory]),
            statements: |_, _| Ok(vec![sql::POOL.inventory(), sql::POOL.windowed()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::window_of(fixture::recorded_inventory(), fixture::RECORDED_AT.map(pool::fixture::row))]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "key": "instance_cpu", "value": 80.0 })
    }
}

impl OwnRead for PoolResourceHistory {
    // Approximately 40 minutes.
    const SELECTS: Selects = Selects::ResourceHistory { keeps_seconds: 40 * 60 };
    const SOURCES: &'static [&'static str] = &[POOL_RESOURCES.id];
    const READER: Reader = Reader::ResourceHistory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    // At most eight pages. Each pool page can cost a pressure check, an anchor check and the samples.
    const PAGES: u32 = 8;
    const READER_QUERIES: u32 = 8 + 3 * PAGES;
    const PAGE_BYTES: u32 = 1024 * 1024;
    CollectionBudget {
        page_rows: requested.page_rows.min(250),
        page_bytes: requested.page_bytes.min(PAGE_BYTES),
        total_bytes: requested.total_bytes.min(PAGES * PAGE_BYTES),
        max_pages: requested.max_pages.min(PAGES),
        max_queries: requested.max_queries.min(READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

pub struct Window {
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
}
impl Window {
    pub fn new(from: DateTime<Utc>, until: DateTime<Utc>) -> Result<Self> {
        if from >= until {
            return Err(invalid_data());
        }
        Ok(Self { from, until })
    }
    pub fn contains(&self, at: &str) -> Result<bool> {
        let at = culprit_model::parse_utc_instant(at).map_err(|_| invalid_data())?;
        Ok(at >= self.from && at < self.until)
    }
    fn parameters(&self) -> Result<[SqlParameter; 2]> {
        Ok([UtcPredicate::AtOrAfter.parameter(self.from)?, UtcPredicate::Before.parameter(self.until)?])
    }
}
pub async fn inventory<R: SqlServerSession>(io: &mut R, window: &Window) -> Result<Inventory> {
    Inventory::decode(&inventory_row(io, window, &sql::DATABASE.inventory()).await?, window)
}
pub async fn inventory_row<R: SqlServerSession>(io: &mut R, window: &Window, query: &str) -> Result<NativeRow> {
    let rows = io.query(query, window.parameters()?.into(), 1).await.map_err(ReadError::into_error)?;
    if rows.len() != 1 {
        return Err(invalid_data());
    }
    rows.into_iter().next().ok_or_else(invalid_data)
}
pub async fn retained<R: SqlServerSession>(io: &mut R) -> ReadResult<Vec<Sample>> {
    let rows = io
        .query(
            &sql::DATABASE.retained(),
            vec![SqlParameter::Integer(i64::from(MAX_RETAINED_SAMPLES) + 1)],
            MAX_RETAINED_SAMPLES as usize + 1,
        )
        .await?;
    if rows.len() > MAX_RETAINED_SAMPLES as usize {
        return Err(ReadError::Stopped(CollectionStop::RowLimit));
    }
    samples(rows, None)
}
pub async fn windowed<R: SqlServerSession>(
    io: &mut R,
    window: &Window,
    after: Option<&str>,
    limit: u32,
) -> ReadResult<Vec<Sample>> {
    decode_window(io, window, after, limit, None).await
}
/// Same native SQL/decoder; the optional CURRENT reader projection never becomes a historical member ID.
pub async fn windowed_on_reader<R: SqlServerSession>(
    io: &mut R,
    window: &Window,
    after: Option<&str>,
    limit: u32,
    reader: &crate::local_source::Context,
) -> ReadResult<Vec<Sample>> {
    decode_window(io, window, after, limit, Some(reader)).await
}
async fn decode_window<R: SqlServerSession>(
    io: &mut R,
    window: &Window,
    after: Option<&str>,
    limit: u32,
    reader: Option<&crate::local_source::Context>,
) -> ReadResult<Vec<Sample>> {
    windowed_rows(io, window, after, limit, &sql::DATABASE.windowed())
        .await?
        .iter()
        .map(|row| {
            if let Some(reader) = reader {
                let deployment = crate::platform::NativeDeployment::decode(row)?;
                if crate::row::integer(row, "engine_edition")? != reader.activity.edition
                    || deployment.replica_id() != reader.activity.replica_id.as_deref()
                {
                    return Err(CollectionStop::SourceChanged.error());
                }
            }
            Sample::decode(row)
        })
        .collect::<Result<Vec<_>>>()
        .map_err(ReadError::from)
}
async fn windowed_rows<R: SqlServerSession>(
    io: &mut R,
    window: &Window,
    after: Option<&str>,
    limit: u32,
    query: &str,
) -> ReadResult<Vec<NativeRow>> {
    if limit == 0 || limit > MAX_RETAINED_SAMPLES {
        return Err(invalid_data().into());
    }
    let after = after.map(canonical_time).transpose()?;
    if let Some(after) = &after
        && !window.contains(after)?
    {
        return Err(invalid_data().into());
    }
    let [from, until] = window.parameters()?;
    // The cursor names the last native sample. It cannot fall between native ticks.
    let cursor = match &after {
        Some(at) => UtcPredicate::Equal.text_parameter(at)?,
        None => SqlParameter::Text(String::new()),
    };
    let rows = io
        .query(query, vec![SqlParameter::Integer(i64::from(limit) + 1), from, until, cursor], limit as usize + 1)
        .await?;
    if rows.len() > limit as usize + 1 {
        return Err(invalid_data().into());
    }
    let mut previous = after.as_deref().map(UtcInstant::parse).transpose()?;
    for row in &rows {
        let at = UtcInstant::parse(&text(row, "sample_at")?)?;
        if !window.contains(at.as_str())? || previous.as_ref().is_some_and(|previous| previous >= &at) {
            return Err(invalid_data().into());
        }
        previous = Some(at);
    }
    Ok(rows)
}
pub fn samples(rows: Vec<NativeRow>, after: Option<&str>) -> ReadResult<Vec<Sample>> {
    let samples = rows.iter().map(Sample::decode).collect::<Result<Vec<_>>>()?;
    let mut before = after.map(UtcInstant::parse).transpose()?;
    for sample in &samples {
        let at = Some(UtcInstant::parse(&sample.at)?);
        if before.is_some() && before >= at {
            return Err(invalid_data().into());
        }
        before = at;
    }
    Ok(samples)
}
#[derive(Default)]
pub struct Summary {
    pub data_io_accounting: DataIoAccounting,
    pub data_io: Option<f64>,
    pub data_io_peak: Option<f64>,
    pub memory: Option<f64>,
}
impl Summary {
    pub fn from_samples(samples: &[Sample]) -> Self {
        let data_io: Vec<_> = samples.iter().filter_map(|sample| sample.value(Metric::DataIo)).collect();
        let memory: Vec<_> = samples.iter().filter_map(|sample| sample.value(Metric::Memory)).collect();
        fn mean(values: &[f64]) -> Option<f64> {
            (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
        }
        let accounting = DataIoAccounting::common(
            samples
                .iter()
                .filter(|sample| sample.value(Metric::DataIo).is_some())
                .map(|sample| sample.data_io_accounting),
        );
        // Different measured resources are not one comparable utilization series, even if both use percent units.
        let data_io_peak = accounting.and_then(|_| data_io.iter().copied().reduce(f64::max));
        let data_io = accounting.and_then(|_| mean(&data_io));
        Self { data_io_accounting: accounting.unwrap_or_default(), data_io, data_io_peak, memory: mean(&memory) }
    }
}

#[cfg(test)]
mod tests;
