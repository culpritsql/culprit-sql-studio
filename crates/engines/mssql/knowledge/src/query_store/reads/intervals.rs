//! Native interval boundaries have one projection and decoder for capture and scheduler discovery.
use crate::row::{integer, invalid_data, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::UtcPredicate;
use culprit_model::Result;
use culprit_model::time::{TelemetryInterval, canonical_time};
use culprit_protocol::{CollectionStop, collector_fleet::IntervalDiscoveryRequest};

use crate::query_store::intervals::{CLOCK, select};

const NEIGHBOURS: &str = ", CASE WHEN EXISTS (SELECT 1 FROM sys.query_store_runtime_stats_interval older WHERE older.start_time<i.start_time) THEN 1 ELSE 0 END AS has_older, CASE WHEN EXISTS (SELECT 1 FROM sys.query_store_runtime_stats_interval newer WHERE newer.start_time>i.start_time) THEN 1 ELSE 0 END AS has_newer";

/// Whether Query Store has another interval on each side of the one that is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbours {
    pub older: bool,
    pub newer: bool,
}

pub(crate) fn exact_sql() -> String {
    select(
        NEIGHBOURS,
        "start_time=CONVERT(datetimeoffset,@P2,127) AND end_time=CONVERT(datetimeoffset,@P3,127) AND end_time<=SYSDATETIMEOFFSET()",
    )
}

pub(crate) fn page_sql(continuation: bool) -> String {
    let predicate = "end_time>CONVERT(datetimeoffset,@P2,127) AND end_time<=CONVERT(datetimeoffset,@P3,127) AND end_time<=CONVERT(datetimeoffset,@P4,127)";
    if continuation {
        select(
            "",
            &format!(
                "{predicate} AND (end_time>CONVERT(datetimeoffset,@P5,127) OR (end_time=CONVERT(datetimeoffset,@P5,127) AND runtime_stats_interval_id>@P6))"
            ),
        )
    } else {
        select("", predicate)
    }
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub end: String,
    pub id: i64,
}
impl Position {
    pub fn of(interval: &TelemetryInterval) -> Result<Self> {
        Ok(Self { end: canonical_time(&interval.until)?, id: interval.native_id.parse().map_err(|_| invalid_data())? })
    }
    pub fn is_valid(&self) -> bool {
        self.id > 0 && self.end.len() <= 64 && canonical_time(&self.end).is_ok()
    }
    fn follows(&self, previous: &Self) -> bool {
        let times =
            culprit_model::parse_utc_instant(&self.end).ok().zip(culprit_model::parse_utc_instant(&previous.end).ok());
        times.is_some_and(|(end, before)| (end, self.id) > (before, previous.id))
    }
}
fn decode(row: &crate::row::NativeRow) -> Result<TelemetryInterval> {
    let interval = crate::query_store::intervals::decode(row)?;
    Ok(TelemetryInterval {
        native_id: interval.id.to_string(),
        from: canonical_time(interval.from.as_str())?,
        until: canonical_time(interval.until.as_str())?,
    })
}
pub async fn exact<R: SqlServerSession>(
    reader: &mut R,
    bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
) -> Result<(TelemetryInterval, Neighbours)> {
    let (from, until) = bounds;
    let unavailable = || culprit_model::Error::invalid(culprit_model::t!("collection.exact_closed_interval"));
    let endpoint = |at| UtcPredicate::Equal.parameter(at).map_err(|_| unavailable());
    let sql = exact_sql();
    let parameters = vec![SqlParameter::Integer(2), endpoint(from)?, endpoint(until)?];
    let rows = reader.query(&sql, parameters, 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(unavailable()) };
    let has = |name| integer(row, name).map(|value| value != 0);
    Ok((decode(row)?, Neighbours { older: has("has_older")?, newer: has("has_newer")? }))
}
pub async fn clock<R: SqlServerSession>(reader: &mut R) -> Result<(String, Option<String>)> {
    let rows = reader.query(CLOCK, vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Ok((
        canonical_time(&text(row, "observed_at")?)?,
        optional_text(row, "metadata_from")?.map(|at| canonical_time(&at)).transpose()?,
    ))
}
pub async fn page<R: SqlServerSession>(
    reader: &mut R,
    request: &IntervalDiscoveryRequest,
    at: &str,
    after: Option<&Position>,
) -> Result<Vec<TelemetryInterval>> {
    request.validate()?;
    let (from, until) = request.bounds()?;
    let mut parameters = vec![
        SqlParameter::Integer(i64::from(request.limit) + 1),
        UtcPredicate::After.parameter(from)?,
        UtcPredicate::AtOrBefore.parameter(until)?,
        UtcPredicate::AtOrBefore.text_parameter(at)?,
    ];
    if let Some(after) = after {
        if !after.is_valid() {
            return Err(invalid_data());
        }
        parameters.extend([UtcPredicate::Equal.text_parameter(&after.end)?, SqlParameter::Integer(after.id)]);
    }
    let rows = reader
        .query(&page_sql(after.is_some()), parameters, request.limit as usize + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > request.limit as usize + 1 {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut previous = after.cloned();
    rows.iter()
        .map(|row| {
            let interval = decode(row)?;
            let position = Position::of(&interval)?;
            if previous.as_ref().is_some_and(|previous| !position.follows(previous)) {
                return Err(invalid_data());
            }
            previous = Some(position);
            Ok(interval)
        })
        .collect()
}

#[cfg(test)]
mod tests;
