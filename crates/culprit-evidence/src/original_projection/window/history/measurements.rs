//! A native runtime has one identity per observation. Waits are independent
//! measurements, distinguished by both the native key and the source category.
use super::invalid;
use culprit_model::{Result, identity::NativeIdentity, locate_error, runtime_measurement::NativeMeasurementKey};
use std::collections::{BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct Measurements<'a> {
    rows: HashMap<&'a NativeIdentity, Readings<'a>>,
}

#[derive(Default)]
struct Readings<'a> {
    runtime: Option<Reading<'a>>,
    waits: BTreeSet<&'a str>,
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
        let is_new = match wait_category {
            Some(category) => readings.waits.insert(category),
            None => readings.runtime.replace(Reading { key, position }).is_none(),
        };
        if is_new { Ok(()) } else { Err(locate_error!(invalid())) }
    }

    /// The caller can only cite a measured runtime. Sharing a native number with another cohort grants no link to it.
    /// The waits of a plan have the same key and the same definitions, so they add nothing to its runtime row. With one
    /// link for each wait category a finding about many plans would exceed the references that it may have.
    pub(super) fn positions(&self, key: &NativeMeasurementKey, positions: &mut BTreeSet<usize>) -> Result<()> {
        let readings = self.rows.get(&key.native).ok_or_else(|| locate_error!(invalid()))?;
        let runtime = readings.runtime.as_ref().filter(|row| row.key == key).ok_or_else(|| locate_error!(invalid()))?;
        positions.extend(runtime.position);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::runtime_measurement::StatementReferences;

    #[test]
    fn a_plan_links_its_matching_runtime_once_however_many_waits_it_has() {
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
        assert_eq!(positions, BTreeSet::from([4]), "a finding may have 256 links for all of its plans");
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
