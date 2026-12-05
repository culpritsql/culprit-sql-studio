//! The current ClickHouse operational envelope has one native projection.
use super::*;

pub(super) fn declared(key: &MeaningKey) -> Result<Option<&'static dyn OperationalProjection>> {
    let dataset = SnapshotDataset::Operational;
    if is_clickhouse_operational_source(key.source.as_str())
        && key.stream == dataset.stream()
        && key.dataset == dataset.qualified_name()?
    {
        if key.owner != crate::engine_ids::CLICKHOUSE {
            return Err(crate::locate_error!(DeliveryProblem::Integrity.error()));
        }
        return Ok(Some(&crate::facts::clickhouse::retained::Projection));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_operational_meaning_reserves_both_exact_source_keys_for_their_owner() {
        let dataset = SnapshotDataset::Operational;
        for source in [CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_NODE_SOURCE] {
            let mut key = MeaningKey {
                owner: crate::engine_ids::CLICKHOUSE,
                stream: dataset.stream(),
                dataset: dataset.qualified_name().unwrap(),
                source: SourceId::parse(source).unwrap(),
            };
            assert!(declared(&key).unwrap().is_some());
            key.owner = crate::engine_ids::POSTGRES;
            let error = declared(&key).err().unwrap();
            assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
            key.owner = crate::engine_ids::CLICKHOUSE;
            key.dataset = SnapshotDataset::CurrentRequestWork.qualified_name().unwrap();
            assert!(declared(&key).unwrap().is_none());
        }
    }
}
