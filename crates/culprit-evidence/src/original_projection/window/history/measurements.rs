//! A native runtime has one identity per observation. Waits are independent
//! measurements, distinguished by both the native key and the source category.
use super::invalid;
use culprit_model::{Result, identity::NativeIdentity, locate_error, runtime_measurement::NativeMeasurementKey};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct Measurements<'a> {
    rows: HashMap<&'a NativeIdentity, Readings<'a>>,
}

#[derive(Default)]
struct Readings<'a> {
    runtime: Option<Reading<'a>>,
    waits: BTreeMap<&'a str, Reading<'a>>,
}

struct Reading<'a> {
    key: &'a NativeMeasurementKey,
    /// Unresolved definitions may contribute cost but have no diagnostic reference.
    position: Option<usize>,
}

impl<'a> Measurements<'a> {
    pub(super) fn include(
        &mut self,
        key: &'a NativeMeasurementKey,
        wait_category: Option<&'a str>,
        position: Option<usize>,
    ) -> Result<()> {
        let readings = self.rows.entry(&key.native).or_default();
        let reading = Reading { key, position };
        match wait_category {
            Some(category) => {
                let std::collections::btree_map::Entry::Vacant(slot) = readings.waits.entry(category) else {
                    return Err(locate_error!(invalid()));
                };
                slot.insert(reading);
            }
            None if readings.runtime.is_none() => readings.runtime = Some(reading),
            None => return Err(locate_error!(invalid())),
        }
        Ok(())
    }

    /// The caller can only cite a measured runtime. Sharing a native number with
    /// another cohort or an unrelated wait grants no link to either one.
    pub(super) fn positions(&self, key: &NativeMeasurementKey, positions: &mut BTreeSet<usize>) -> Result<()> {
        let readings = self.rows.get(&key.native).ok_or_else(|| locate_error!(invalid()))?;
        let runtime = readings.runtime.as_ref().filter(|row| row.key == key).ok_or_else(|| locate_error!(invalid()))?;
        positions.extend(runtime.position);
        positions.extend(readings.waits.values().filter(|row| row.key == key).filter_map(|row| row.position));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::runtime_measurement::StatementReferences;

    #[test]
    fn only_a_matching_runtime_can_link_ordered_wait_categories() {
        let key = NativeMeasurementKey {
            native: NativeIdentity::new("one"),
            references: StatementReferences::default(),
            cohort: None,
        };
        let other = NativeMeasurementKey { cohort: Some(NativeIdentity::new("another-group")), ..key.clone() };
        let mut rows = Measurements::default();
        rows.include(&key, Some("locks"), Some(9)).unwrap();
        rows.include(&key, Some("io"), Some(2)).unwrap();
        rows.include(&other, Some("cpu"), Some(3)).unwrap();
        let mut positions = BTreeSet::new();
        assert!(rows.positions(&key, &mut positions).is_err());
        rows.include(&key, None, Some(4)).unwrap();
        assert!(rows.positions(&other, &mut positions).is_err());
        rows.positions(&key, &mut positions).unwrap();
        assert_eq!(positions, BTreeSet::from([2, 4, 9]));
        assert!(rows.include(&other, Some("io"), Some(10)).is_err());
        assert!(rows.include(&other, None, Some(11)).is_err());
    }

    #[test]
    fn unresolved_runtime_has_no_link_and_cannot_recur_at_another_position() {
        let key = NativeMeasurementKey {
            native: NativeIdentity::new("one"),
            references: StatementReferences::default(),
            cohort: None,
        };
        let mut rows = Measurements::default();
        rows.include(&key, None, None).unwrap();
        let mut positions = BTreeSet::new();
        rows.positions(&key, &mut positions).unwrap();
        assert!(positions.is_empty());
        assert!(rows.include(&key, None, None).is_err());
    }
}
