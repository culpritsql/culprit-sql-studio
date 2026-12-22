//! Length-bounded native definitions. Identity and payload availability precede consumer redaction.
pub use super::catalog_sql::definitions::{Kind, PayloadRead};
use super::payload::Payload;
use super::reader::Reader;
use crate::query_store::identity as decode;
use crate::row::NativeRow;
use crate::row::{integer, invalid_data};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use culprit_model::workload::{QueryVariantFamily, StatementOrigin};
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, Result};
use std::collections::BTreeMap;

/// Per-definition limits are shared by workload, comparison and individual plan reads.
pub(super) const MAX_QUERY_BYTES: usize = 256 * 1024;
pub(super) const MAX_PLAN_BYTES: usize = 2 * 1024 * 1024;

const LENGTH_BATCH: usize = 128;
const PAGE_NATIVE_BYTES: usize = 8 * 1024 * 1024;
const METADATA_ALLOWANCE: usize = 16 * 1024;
const ENCODING_ALLOWANCE: usize = 3;
#[derive(Clone)]
pub struct Definition {
    pub id: String,
    pub origin: StatementOrigin,
    pub query: Option<NativeQueryIdentity>,
    pub plan: Option<NativePlanIdentity>,
    pub variant_family: Option<QueryVariantFamily>,
    pub object_name: Option<String>,
    pub payload: Payload,
}

/// Validate both ids before the driver opens its pinned session. The native
/// definition must still prove that its plan belongs to the requested query.
pub struct StoredPlan<'a> {
    query_id: &'a str,
    plan_id: &'a str,
}

impl<'a> StoredPlan<'a> {
    pub fn new(query_id: &'a str, plan_id: &'a str) -> Result<Self> {
        decode::definition_id(query_id)?;
        decode::definition_id(plan_id)?;
        Ok(Self { query_id, plan_id })
    }

    pub async fn read<R: SqlServerSession>(
        self,
        mut reader: Reader<R>,
    ) -> Result<Option<crate::plan_capture::MssqlPlan>> {
        let result = reader.definitions(&[self.plan_id.to_owned()], Kind::Plan, MAX_PLAN_BYTES).await;
        let definitions = crate::session::finish(&mut reader, result).await?;
        let Some(definition) = definitions
            .into_iter()
            .find(|definition| definition.plan.as_ref().is_some_and(|plan| plan.query.query_id == self.query_id))
        else {
            return Ok(None);
        };
        definition.payload.text().map(crate::plan_capture::parse).transpose()
    }
}

/// One referenced batch, including optional native family metadata. Both interactive and telemetry readers use the
/// same projection and exact one-row-per-ID admission before either interprets payloads.
pub async fn read_payload<R: SqlServerSession>(
    reader: &mut R,
    ids: &[i64],
    kind: Kind,
    read: PayloadRead,
    layout: Option<super::layout::NativeLayout>,
) -> ReadResult<Vec<NativeRow>> {
    let families = layout.is_some_and(|l| l.variants == super::variants_sql::Availability::Readable);
    let (sql, params) = kind.payloads(ids, read, families)?;
    let row_limit = ids.len().checked_add(1).ok_or_else(invalid_data)?;
    let result = reader.query(&sql, params, row_limit).await;
    let rows = match result {
        Err(ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit)) => {
            return Err(ReadError::Stopped(culprit_protocol::CollectionStop::SourceChanged));
        }
        result => result?,
    };
    order_payloads(ids, rows)
}

// Order the bounded batch here so SQL Server does not sort large text and XML values in tempdb.
fn order_payloads(ids: &[i64], rows: Vec<NativeRow>) -> ReadResult<Vec<NativeRow>> {
    let changed = || ReadError::Stopped(culprit_protocol::CollectionStop::SourceChanged);
    if rows.len() != ids.len() {
        return Err(changed());
    }
    let mut by_id = BTreeMap::new();
    for row in rows {
        let id = integer(&row, "id").map_err(|_| changed())?;
        if by_id.insert(id, row).is_some() {
            return Err(changed());
        }
    }
    ids.iter().map(|id| by_id.remove(id).ok_or_else(changed)).collect()
}
pub async fn read<R: SqlServerSession>(
    reader: &mut Reader<R>,
    ids: &[String],
    kind: Kind,
    limit: usize,
) -> Result<Vec<Definition>> {
    let mut ids = ids
        .iter()
        .map(|id| id.parse::<i64>().ok().filter(|id| *id >= 0).ok_or_else(invalid_data))
        .collect::<Result<Vec<_>>>()?;
    ids.sort_unstable();
    ids.dedup();
    let mut definitions = Vec::new();
    for batch in ids.chunks(LENGTH_BATCH) {
        let (sql, params) = kind.lengths(batch)?;
        let lengths = reader.read(&sql, params, batch.len()).await?;
        if lengths.len() != batch.len() {
            return Err(invalid_data());
        }
        let mut by_id = BTreeMap::new();
        for row in &lengths {
            if by_id.insert(integer(row, "id")?, size(row)?).is_some() {
                return Err(invalid_data());
            }
        }
        if by_id.keys().copied().collect::<Vec<_>>() != batch {
            return Err(invalid_data());
        }
        let mut start = 0;
        while start < batch.len() {
            let mut used = 0usize;
            let mut end = start;
            while end < batch.len() {
                let bytes = by_id[&batch[end]].filter(|bytes| *bytes <= limit).unwrap_or(0);
                let size = bytes.saturating_mul(ENCODING_ALLOWANCE).saturating_add(METADATA_ALLOWANCE);
                if used + size > PAGE_NATIVE_BYTES {
                    break;
                }
                used += size;
                end += 1;
            }
            if end == start {
                return Err(culprit_protocol::CollectionStop::ByteLimit.error());
            }
            let layout = reader.definition_layout();
            let rows = read_payload(reader, &batch[start..end], kind, PayloadRead::Inline(limit), layout)
                .await
                .map_err(ReadError::into_error)?;
            let mut decoded = BTreeMap::new();
            for row in &rows {
                let id = integer(row, "id")?;
                if !batch[start..end].contains(&id) || decoded.contains_key(&id) {
                    return Err(invalid_data());
                }
                let query = if row.str("query_id").is_some() {
                    Some(
                        decode::query_identity(row)
                            .map_err(|_| culprit_protocol::CollectionStop::SourceChanged.error())?,
                    )
                } else {
                    None
                };
                let plan = if matches!(kind, Kind::Plan) { decode::plan_identity(row)? } else { None };
                let variant_family = if matches!(kind, Kind::Query) && reader.variant_families_supported() {
                    super::variants_sql::decode(row)?
                } else {
                    None
                };
                let payload = Payload::read(row, size(row)?, limit)?;
                if matches!(kind, Kind::Query) && query.as_ref().is_some_and(|query| query.query_id != id.to_string())
                    || matches!(kind, Kind::Plan) && plan.as_ref().is_some_and(|plan| plan.plan_id != id.to_string())
                    || query.is_none() && payload.text().is_some()
                {
                    return Err(culprit_protocol::CollectionStop::SourceChanged.error());
                }
                decoded.insert(
                    id,
                    Definition {
                        id: id.to_string(),
                        origin: crate::statement_origin::read_in(row, payload.text(), reader.engine().grammar()).origin,
                        query,
                        plan,
                        variant_family,
                        object_name: row.str("object_name"),
                        payload,
                    },
                );
            }
            definitions.extend(decoded.into_values());
            start = end;
        }
    }
    Ok(definitions)
}
fn size(row: &NativeRow) -> Result<Option<usize>> {
    use crate::row::Val;
    match row.columns().find(|(name, _)| *name == "source_bytes").map(|(_, value)| value) {
        Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) if *value >= 0 => Ok(Some(crate::row::narrow(*value)?)),
        _ => Err(invalid_data()),
    }
}

#[cfg(test)]
mod stored_plan_tests {
    use super::*;
    use crate::row::Val;

    fn payload(id: i64) -> NativeRow {
        NativeRow::of(&[("id", Val::Int(id))])
    }

    #[test]
    fn payload_order_is_restored_only_for_exact_membership() {
        let ids = [2, 11];
        let rows = order_payloads(&ids, vec![payload(11), payload(2)]).unwrap();
        assert_eq!(rows.iter().map(|row| integer(row, "id").unwrap()).collect::<Vec<_>>(), [2, 11]);
        for invalid in [vec![payload(2)], vec![payload(2), payload(2)], vec![payload(2), payload(10)]] {
            assert!(matches!(
                order_payloads(&ids, invalid),
                Err(ReadError::Stopped(culprit_protocol::CollectionStop::SourceChanged))
            ));
        }
    }

    #[test]
    fn stored_plan_rejects_malformed_or_oversized_ids_before_native_acquisition() {
        for invalid in ["", " 1", "1 ", "1.0", "＋1", "-1", "+1", "9223372036854775808", "00000000000000000001"] {
            assert!(StoredPlan::new(invalid, "1").is_err());
            assert!(StoredPlan::new("1", invalid).is_err());
        }
        assert!(StoredPlan::new("1", "9223372036854775807").is_ok());
    }
}
