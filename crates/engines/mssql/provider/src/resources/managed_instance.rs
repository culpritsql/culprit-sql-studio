//! Documented MI service history uses one bounded selected-window read. Native labels do not identify a host.
use crate::{
    instance,
    read::{NativeRead, NativeStreamRead, Parameter, ReadError, invalid_data},
};
use culprit_model::{Result, time::canonical_time};
use culprit_mssql_knowledge::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS, MssqlManagedInstanceResourceSample,
};
use culprit_mssql_knowledge::resources::managed_instance::{decode_frame_sample, layout, sql};
use culprit_mssql_knowledge::resources::{InstancePointClock, instance_point_columns};
use culprit_protocol::CollectionStop;
pub(crate) use layout::Layout;

pub(crate) async fn layout<R: NativeRead>(reader: &mut R, major: u32) -> Result<Layout> {
    let rows = reader.query(&sql::layout(), vec![], layout::Field::ALL.len()).await.map_err(ReadError::into_error)?;
    decode_layout(&rows, major)
}

fn decode_layout(rows: &[crate::value::Rec], major: u32) -> Result<Layout> {
    Layout::decode(rows.iter().map(std::ops::Deref::deref), major)
}
pub(crate) struct Read {
    pub observed_at: String,
    pub records: Vec<MssqlManagedInstanceResourceSample>,
    pub native_rows: u32,
    pub limited: bool,
}
pub(crate) async fn read<R: NativeStreamRead>(
    reader: &mut R,
    window: &super::Window,
    layout: &Layout,
    limit: u32,
    owner: &instance::Context,
) -> Result<Read> {
    if !layout.available() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let limit = limit.min(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    reader
        .begin_stream(
            &sql::samples(layout, &instance_point_columns(InstancePointClock::ManagedInstanceRead)),
            vec![
                Parameter::Text(window.from.to_rfc3339()),
                Parameter::Text(window.until.to_rfc3339()),
                Parameter::Integer(i64::from(limit) + 1),
            ],
            limit as usize + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    let mut rows = Vec::new();
    loop {
        let batch = reader.next_batch().await.map_err(ReadError::into_error)?;
        if batch.rows.is_empty() && !batch.complete {
            return Err(invalid_data());
        }
        if rows.len().saturating_add(batch.rows.len()) > limit as usize + 1 {
            return Err(CollectionStop::RowLimit.error());
        }
        rows.extend(batch.rows);
        if batch.complete {
            break;
        }
    }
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
#[cfg(test)]
pub(crate) mod tests;
