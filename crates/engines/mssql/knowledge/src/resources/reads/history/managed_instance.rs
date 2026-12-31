//! Documented MI service history uses one bounded selected-window read. Native labels do not identify a host.
pub mod capture;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::PlainSubject;
use crate::instance;
use crate::platform::ENGINE_EDITION_MANAGED_INSTANCE;
use crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS, MssqlManagedInstanceResourceSample,
};
use crate::resources::managed_instance::{bounded_budget, decode_frame_sample, layout, sql};
use crate::resources::{InstancePointClock, instance_point_columns};
use crate::rights;
use crate::row::invalid_data;
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::time::canonical_time;
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{CollectionStop, RecipePurpose, recipes::RecipeSubject};
pub use layout::Layout;

/// What a managed instance used, one row for each interval that the service measured.
pub struct ManagedInstanceResourceHistory;

impl DeclaredRecipe for ManagedInstanceResourceHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.managed-instance-resource-history"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[ENGINE_EDITION_MANAGED_INSTANCE],
        rights: rights::MANAGED_INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(bounded_budget),
        cost: Cost::Unmeasured("only a managed instance answers it"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::InstanceEpoch]),
            statements: |_, _| Ok(vec![sql::layout(), samples(&Layout::complete())]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let [from, until] = super::fixture::RECORDED_AT;
        vec![vec![
            (&["AS native_object_id"], fixture::layout_rows()),
            (&["AS started_at_ticks", "resource_type"], vec![fixture::frame(from, until)]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "avg_cpu_percent": "12.34", "sku": "General Purpose", "virtual_core_count": "8" })
    }
}

impl OwnRead for ManagedInstanceResourceHistory {
    // Approximately 14 days.
    const SELECTS: Selects = Selects::ResourceHistory { keeps_seconds: 14 * 86_400 };
    const SOURCES: &'static [&'static str] = &[MANAGED_INSTANCE_RESOURCES.id];
    const READER: Reader = Reader::ManagedInstanceHistory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn samples(layout: &Layout) -> String {
    sql::samples(layout, &instance_point_columns(InstancePointClock::ManagedInstanceRead))
}

pub async fn layout<R: SqlServerSession>(reader: &mut R, major: u32) -> Result<Layout> {
    let rows = reader.query(&sql::layout(), vec![], layout::Field::ALL.len()).await.map_err(ReadError::into_error)?;
    decode_layout(&rows, major)
}

pub fn decode_layout(rows: &[crate::row::NativeRow], major: u32) -> Result<Layout> {
    Layout::decode(rows.iter(), major)
}
pub struct Read {
    pub observed_at: String,
    pub records: Vec<MssqlManagedInstanceResourceSample>,
    pub native_rows: u32,
    pub limited: bool,
}

/// A bounded history stream and its decoder share the same validated layout and time window.
pub struct HistoryRead<'a> {
    window: &'a super::Window,
    bounds: [SqlParameter; 2],
    layout: &'a Layout,
    limit: u32,
}
impl<'a> HistoryRead<'a> {
    pub fn new(window: &'a super::Window, layout: &'a Layout, limit: u32) -> Result<Self> {
        if !layout.available() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let limit = limit.min(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS);
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }

        Ok(Self { window, bounds: window.parameters()?, layout, limit })
    }
    pub fn stream(&self) -> crate::session::StreamQuery {
        crate::session::StreamQuery { sql: self.sql(), parameters: self.parameters(), row_limit: self.row_limit() }
    }
    pub fn sql(&self) -> String {
        samples(self.layout)
    }
    pub fn parameters(&self) -> Vec<SqlParameter> {
        let [from, until] = self.bounds.clone();
        vec![from, until, SqlParameter::Integer(i64::from(self.limit) + 1)]
    }
    pub fn row_limit(&self) -> usize {
        self.limit as usize + 1
    }
    pub fn finish(self, rows: Vec<crate::row::NativeRow>, owner: &instance::Context) -> Result<Read> {
        let Self { window, layout, limit, .. } = self;
        if rows.is_empty() || rows.len() > limit as usize + 1 {
            return Err(invalid_data());
        }
        let mut observed = None;
        let mut records = Vec::new();
        let mut previous = None;
        for row in &rows {
            let observer = instance::observation(row)?;
            if observer.context_from_epoch(row)?.as_ref() != Some(owner) {
                return Err(CollectionStop::SourceChanged.error());
            }
            let at = canonical_time(&observer.observed_at)?;
            if observed.as_ref().is_some_and(|previous| previous != &at) {
                return Err(CollectionStop::SourceChanged.error());
            }
            observed = Some(at);
            if let Some(native) = decode_frame_sample(row)? {
                let at = &native.ended_at;
                if !window.contains(at)?
                    || previous.as_ref().is_some_and(|last| last >= at)
                    || !native.fits_layout(&layout.native)
                {
                    return Err(invalid_data());
                }
                previous = Some(at.clone());
                records.push(native);
            } else if rows.len() != 1 {
                return Err(invalid_data());
            }
        }
        let native_rows = records.len() as u32;
        let limited = native_rows > limit;
        records.truncate(limit as usize);
        Ok(Read { observed_at: observed.ok_or_else(invalid_data)?, records, native_rows, limited })
    }
}

#[cfg(test)]
mod tests;
