//! A digest can compare native escalation points only when both findings name the exact
//! measured indexes of one table. Display labels and rendered metric text carry no authority.

use std::collections::BTreeSet;

use super::{EscalationBaseline, EscalationPoints, IndexPopulation, table_key};
use culprit_model::{
    Metric, Unit,
    finding::{CatalogObjectRef, FindingFacts, FindingRole},
    identity::ScanReference,
};

/// A historical count and the increase over two scans are distinct observations.
pub const ESCALATIONS_METRIC: &str = culprit_model::key!("check.lock_escalations.metric.escalations");

pub struct EscalationEvent<'a> {
    count: f64,
    indexes: &'a [CatalogObjectRef],
}

impl<'a> EscalationEvent<'a> {
    /// A valid recorded metric is still useful when no baseline is available.
    pub fn recorded(facts: &'a FindingFacts, metrics: &[Metric]) -> Option<Self> {
        if facts.refine_role != Some(FindingRole::LockEscalations) {
            return None;
        }
        let mut totals = metrics.iter().filter(|metric| metric.is(ESCALATIONS_METRIC));
        let total = totals.next()?;
        (totals.next().is_none()
            && total.unit == Unit::Count
            && total.text.is_none()
            && total.value.is_finite()
            && total.value >= 0.0)
            .then_some(Self { count: total.value, indexes: &facts.catalog_refs })
    }

    pub fn count(&self) -> f64 {
        self.count
    }

    fn table(&self) -> Option<(&str, &str)> {
        let CatalogObjectRef::Index { schema, table, .. } = self.indexes.first()? else { return None };
        Some((schema, table))
    }

    fn matches(&self, points: &EscalationPoints) -> Option<()> {
        let expected = points.values().filter(|point| point.count > 0.0).count();
        if self.indexes.len() != expected {
            return None;
        }
        let owner = self.table()?;
        let mut selected = BTreeSet::new();
        let mut total = 0.0;
        for reference in self.indexes {
            let CatalogObjectRef::Index { schema, table, index } = reference else { return None };
            if (schema.as_str(), table.as_str()) != owner || !selected.insert(index) {
                return None;
            }
            let point = points.get(index)?;
            if point.count <= 0.0 {
                return None;
            }
            total += point.count;
        }
        (total == self.count).then_some(())
    }

    pub fn increase_since(
        &self,
        earlier: &Self,
        previous: &ScanReference,
        baseline: &EscalationBaseline,
        current: &IndexPopulation<'_>,
    ) -> Option<f64> {
        if previous.id.as_ref().is_none_or(|id| id.trim().is_empty()) || baseline.reference.as_ref()? != previous {
            return None;
        }
        let (schema, table) = self.table()?;
        if earlier.table()? != (schema, table) {
            return None;
        }
        let key = table_key(schema, table);
        earlier.matches(baseline.tables.get(&key)?)?;
        self.matches(current.tables.get(&key)?)?;
        baseline.since(current, schema, table)
    }
}

#[cfg(test)]
mod tests {
    use super::{ESCALATIONS_METRIC, EscalationEvent};
    use culprit_model::{
        Metric, Unit,
        finding::{FindingFacts, FindingRole},
    };

    #[test]
    fn only_a_single_numeric_count_can_record_an_escalation_total() {
        let facts = FindingFacts { refine_role: Some(FindingRole::LockEscalations), ..Default::default() };
        let metric = Metric::new("Somme", 3.0, Unit::Count).keyed(ESCALATIONS_METRIC);
        let one = std::slice::from_ref(&metric);
        assert!(EscalationEvent::recorded(&FindingFacts::default(), one).is_none());
        assert_eq!(EscalationEvent::recorded(&facts, one).unwrap().count(), 3.0);
        let altered = [
            Metric { unit: Unit::Ms, ..metric.clone() },
            Metric { value: -1.0, ..metric.clone() },
            Metric { value: f64::NAN, ..metric.clone() },
            Metric { text: Some("3".into()), ..metric.clone() },
            Metric { key: String::new(), ..metric.clone() },
        ];
        for point in altered {
            assert!(EscalationEvent::recorded(&facts, &[point]).is_none());
        }
        assert!(EscalationEvent::recorded(&facts, &[metric.clone(), metric]).is_none());
    }
}
