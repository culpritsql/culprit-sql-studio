//! MySQL owns native operator facts even when normalization discards their raw values.
use culprit_model::plan::PlanProducerFields;
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult};

pub const RAW_NODE_FACTS: &[&str] = &["estimated_filtered_percent", "sort_merge_passes"];

pub fn claim_portable_plan(
    fields: &PlanProducerFields<'_>,
    visitor: &mut OwnerVisitor<'_, EngineId>,
) -> OwnerWalkResult {
    if fields.has_filesort_fields() || fields.has_temporary_table() && fields.plan().engine == crate::ID {
        visitor.claim(&crate::ID)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::PlanNodeFacts;

    #[test]
    fn raw_owner_fields_remain_visible_before_numeric_normalization() {
        for field in RAW_NODE_FACTS {
            let mut raw = serde_json::to_value(PlanNodeFacts::default()).unwrap();
            raw[*field] = (-1).into();
            assert_eq!(raw.get(*field).and_then(serde_json::Value::as_i64), Some(-1));
            let normalized: PlanNodeFacts = serde_json::from_value(raw).unwrap();
            assert!(normalized.estimated_filtered_percent.is_none());
            assert!(normalized.sort_merge_passes.is_none());
        }
    }
}
