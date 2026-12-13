//! Native interval boundaries have one projection and decoder for capture and scheduler discovery.
use crate::row::{invalid_data, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::time::{TelemetryInterval, canonical_time};
use culprit_protocol::CollectionStop;
use culprit_protocol::collector_fleet::IntervalDiscoveryRequest;

use crate::query_store::intervals::{CLOCK, select};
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
        let times = chrono::DateTime::parse_from_rfc3339(&self.end)
            .ok()
            .zip(chrono::DateTime::parse_from_rfc3339(&previous.end).ok());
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
) -> Result<TelemetryInterval> {
    let (from, until) = bounds;
    let rows = reader.query(
        &select("start_time=CONVERT(datetimeoffset,@P2,127) AND end_time=CONVERT(datetimeoffset,@P3,127) AND end_time<=SYSDATETIMEOFFSET()"),
        vec![SqlParameter::Integer(2),SqlParameter::Text(from.to_rfc3339()),SqlParameter::Text(until.to_rfc3339())],2,
    ).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.exact_closed_interval")));
    };
    decode(row)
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
        SqlParameter::Text(from.to_rfc3339()),
        SqlParameter::Text(until.to_rfc3339()),
        SqlParameter::Text(canonical_time(at)?),
    ];
    let predicate = "end_time>CONVERT(datetimeoffset,@P2,127) AND end_time<=CONVERT(datetimeoffset,@P3,127) AND end_time<=CONVERT(datetimeoffset,@P4,127)";
    let predicate = if let Some(after) = after {
        if !after.is_valid() {
            return Err(invalid_data());
        }
        parameters.extend([SqlParameter::Text(after.end.clone()), SqlParameter::Integer(after.id)]);
        format!(
            "{predicate} AND (end_time>CONVERT(datetimeoffset,@P5,127) OR (end_time=CONVERT(datetimeoffset,@P5,127) AND runtime_stats_interval_id>@P6))"
        )
    } else {
        predicate.into()
    };
    let rows = reader
        .query(&select(&predicate), parameters, request.limit as usize + 1)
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
