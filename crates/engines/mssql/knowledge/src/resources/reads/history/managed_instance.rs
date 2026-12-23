//! Documented MI service history uses one bounded selected-window read. Native labels do not identify a host.
pub mod capture;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
use crate::instance;
use crate::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS, MssqlManagedInstanceResourceSample,
};
use crate::resources::managed_instance::{decode_frame_sample, layout, sql};
use crate::resources::{InstancePointClock, instance_point_columns};
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::time::canonical_time;
use culprit_protocol::CollectionStop;
pub use layout::Layout;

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
        sql::samples(self.layout, &instance_point_columns(InstancePointClock::ManagedInstanceRead))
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
