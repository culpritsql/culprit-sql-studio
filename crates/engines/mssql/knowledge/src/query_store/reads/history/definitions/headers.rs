//! Keep XML and its length out of runtime and wait pages. Inspect metadata only
//! for distinct referenced IDs. A large plan gets a smaller, separately admitted
//! header read with room for its entire digest, even if its length has changed.
use super::{Kind, PayloadRead, optional_size, read_payload};
use crate::{
    query_store::reads::{
        catalog_sql::definitions::{fingerprint_bytes_per_plan, large_plan_capacity},
        history::description::Description,
        layout::NativeLayout,
        payload::Payload,
    },
    row::{NativeRow, invalid_data as malformed},
    session::{ReadError, ReadResult, SqlServerSession},
};

pub(super) async fn read(
    session: &mut impl SqlServerSession,
    ids: &[i64],
    kind: Kind,
    source: &Description,
    limit: usize,
) -> ReadResult<Vec<NativeRow>> {
    let layout = source.history.settings.layout;
    let mut rows = metadata(session, ids, kind, layout, limit).await?;
    if matches!(kind, Kind::Query) {
        return Ok(rows);
    }
    let per_plan = fingerprint_bytes_per_plan(ids.len());
    let mut large = Vec::new();
    for (position, row) in rows.iter().enumerate() {
        if optional_size(row)?.is_some_and(|size| size > per_plan && size <= limit)
            && Payload::query_store_protection(row)?.is_none()
        {
            large.push(position);
        }
    }
    for positions in large.chunks(large_plan_capacity(limit)) {
        source.acquisition.admit(session).await.map_err(ReadError::Source)?;
        let selected = positions.iter().map(|&index| ids[index]).collect::<Vec<_>>();
        let observed = metadata(session, &selected, kind, layout, limit).await?;
        // Never splice a digest into an older row. The same identity, size and
        // permissions checks apply to the entire newly observed plan header.
        for (&index, row) in positions.iter().zip(observed) {
            rows[index] = row;
        }
    }
    Ok(rows)
}

async fn metadata(
    session: &mut impl SqlServerSession,
    ids: &[i64],
    kind: Kind,
    layout: NativeLayout,
    limit: usize,
) -> ReadResult<Vec<NativeRow>> {
    let rows = read_payload(session, ids, kind, PayloadRead::Header(limit), Some(layout)).await?;
    if rows.iter().any(|row| row.text_view("payload").is_some_and(|s| !s.is_empty())) {
        return Err(malformed().into());
    }
    Ok(rows)
}
