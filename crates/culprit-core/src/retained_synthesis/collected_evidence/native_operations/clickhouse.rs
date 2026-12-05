//! The current ClickHouse operational envelope has one native projection.
use super::*;

pub(super) fn declared(key: &MeaningKey) -> Result<Option<&'static dyn OperationalProjection>> {
    let dataset = SnapshotDataset::Operational;
    if key.owner == crate::engine_ids::CLICKHOUSE
        && is_clickhouse_operational_source(key.source.as_str())
        && key.stream == dataset.stream()
        && key.dataset == dataset.qualified_name()?
    {
        return Ok(Some(&crate::facts::clickhouse::retained::Projection));
    }
    Ok(None)
}
