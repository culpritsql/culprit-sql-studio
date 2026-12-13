//! A settings change needs two complete native observations. Clock order alone
//! cannot establish a common source, physical owner, or configuration roster.
use super::{
    OriginalProjection, OriginalProjectionTypes, SelectedOriginals,
    catalog::{CatalogPolicy, CatalogSource},
    invalid,
    state::SnapshotEnvelope,
};
use chrono::{DateTime, FixedOffset};
use culprit_model::{
    MeasurementScope, Result, catalog::Setting, derived_diagnosis::DerivedContextIssue as Issue,
    error_detail::DeliveryProblem, locate_error, time::canonical_time,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, SourcePartition,
    derived_diagnosis::DerivedChangeEvaluation,
    synthesis_catalog::{CatalogCutoff, CatalogRole},
};
use std::collections::BTreeMap;

struct Candidate<'a, D: OriginalProjectionTypes> {
    original: &'a dyn OriginalProjection<D>,
    input: usize,
    until: DateTime<FixedOffset>,
    key: (&'a str, &'a SourcePartition),
    observed_from: &'a str,
    observed_until: &'a str,
}

pub struct Selection<'a, D: OriginalProjectionTypes> {
    pair: Option<SettingsPair<'a, D>>,
    issues: Vec<Issue>,
}

struct SettingsPair<'a, D: OriginalProjectionTypes> {
    previous: &'a dyn OriginalProjection<D>,
    current: &'a dyn OriginalProjection<D>,
    previous_input: u16,
    current_input: u16,
    observed_after: String,
    observed_until: String,
}

impl<'a, D: OriginalProjectionTypes> Selection<'a, D> {
    pub fn select(originals: &SelectedOriginals<'a, D>, policy: CatalogPolicy) -> Result<Self>
    where
        D::Source: CatalogSource,
    {
        let cutoff = CatalogCutoff::at(originals.primary().collected_from())?;
        let mut selected = Self { pair: None, issues: Vec::new() };
        let mut candidates = Vec::new();
        for (input, &original) in originals.all().iter().enumerate() {
            let Some(header) = original
                .source()
                .snapshot()
                .filter(|header| header.dataset == culprit_protocol::DatasetFields::Settings)
            else {
                continue;
            };
            let Some(source) = policy.qualify(originals.primary().source(), original.source()) else {
                selected.issue(Issue::UnqualifiedCatalogScope);
                continue;
            };
            let role = if input == 0 { CatalogRole::Primary } else { CatalogRole::Companion };
            match cutoff.admit(original.collected_until(), role) {
                Ok(until) => candidates.push(Candidate {
                    original,
                    input,
                    until,
                    key: (source.name, source.partition),
                    observed_from: &header.observed_from,
                    observed_until: &header.observed_until,
                }),
                Err(Issue::UnknownCatalogClock) => return Err(locate_error!(invalid())),
                Err(issue) => selected.issue(issue),
            }
        }
        candidates.sort_by_key(|candidate| candidate.until);
        let [older @ .., previous, current] = candidates.as_slice() else { return Ok(selected) };
        if previous.until == current.until || older.last().is_some_and(|earlier| earlier.until == previous.until) {
            selected.issue(Issue::AmbiguousCatalog);
        } else if previous.key != current.key {
            selected.issue(Issue::UnqualifiedCatalogScope);
        } else if previous.until > time(current.original.collected_from())?
            || time(previous.observed_until)? > time(current.observed_from)?
        {
            selected.issue(Issue::UnknownCatalogClock);
        } else {
            // The change occurred somewhere between observations. These bounds are
            // deliberately the widest supported by the two original acquisition clocks.
            selected.pair = Some(SettingsPair {
                previous: previous.original,
                current: current.original,
                previous_input: previous.input.try_into().map_err(|_| DeliveryProblem::Capacity.error())?,
                current_input: current.input.try_into().map_err(|_| DeliveryProblem::Capacity.error())?,
                observed_after: canonical_time(previous.original.collected_from())?,
                observed_until: canonical_time(current.original.collected_until())?,
            });
        }
        Ok(selected)
    }

    pub fn endpoints(&self) -> impl Iterator<Item = &'a dyn OriginalProjection<D>> + '_ {
        self.pair.iter().flat_map(|pair| [pair.previous, pair.current])
    }

    pub fn compare(
        mut self,
        read: impl Fn(&dyn OriginalProjection<D>) -> std::result::Result<Configurations, Issue>,
    ) -> ComparisonPlan<'a, D> {
        let comparison = self.pair.take().and_then(|pair| match pair.compare(read) {
            Ok(valid) => Some(valid),
            Err(issue) => {
                self.issue(issue);
                None
            }
        });
        ComparisonPlan { comparison, issues: self.issues }
    }

    fn issue(&mut self, issue: Issue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

fn time(value: &str) -> Result<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(value).map_err(|_| locate_error!(invalid()))
}

#[derive(Default)]
pub struct Configurations {
    // Preserve the published stable ordering of source, namespace, native name and scope.
    settings: BTreeMap<Vec<u8>, Setting>,
    positions: BTreeMap<String, usize>,
}

impl Configurations {
    pub fn record(
        &mut self,
        position: usize,
        source: &str,
        namespace: &str,
        name: &str,
        scope: MeasurementScope,
        setting: Setting,
    ) -> std::result::Result<(), Issue> {
        let key = serde_json::to_vec(&(source, namespace, name, scope)).map_err(|_| Issue::PartialCatalog)?;
        let projected = setting.name.to_ascii_lowercase();
        if self.settings.contains_key(&key) || self.positions.contains_key(&projected) {
            return Err(Issue::AmbiguousCatalog);
        }
        self.positions.insert(projected, position);
        self.settings.insert(key, setting);
        Ok(())
    }

    fn has_same_roster(&self, other: &Self) -> bool {
        !self.settings.is_empty() && self.settings.keys().eq(other.settings.keys())
    }

    fn values(&self) -> Vec<Setting> {
        self.settings.values().cloned().collect()
    }

    fn position(&self, name: &str) -> Result<usize> {
        self.positions.get(&name.to_ascii_lowercase()).copied().ok_or_else(|| locate_error!(invalid()))
    }
}

impl<'a, D: OriginalProjectionTypes> SettingsPair<'a, D> {
    fn compare(
        self,
        read: impl Fn(&dyn OriginalProjection<D>) -> std::result::Result<Configurations, Issue>,
    ) -> std::result::Result<Comparison<'a, D>, Issue> {
        let before = read(self.previous)?;
        let after = read(self.current)?;
        if !before.has_same_roster(&after) {
            return Err(Issue::PartialCatalog);
        }
        Ok(Comparison { pair: self, before, after })
    }
}

pub struct ComparisonPlan<'a, D: OriginalProjectionTypes> {
    pub comparison: Option<Comparison<'a, D>>,
    pub issues: Vec<Issue>,
}

pub struct Comparison<'a, D: OriginalProjectionTypes> {
    pair: SettingsPair<'a, D>,
    before: Configurations,
    after: Configurations,
}

impl<'a, D: OriginalProjectionTypes> Comparison<'a, D> {
    pub fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::Settings {
            previous_input: self.pair.previous_input,
            current_input: self.pair.current_input,
            observed_after: self.pair.observed_after.clone(),
            observed_until: self.pair.observed_until.clone(),
        }
    }

    pub fn before(&self) -> (&'a dyn OriginalProjection<D>, Vec<Setting>, &str) {
        (self.pair.previous, self.before.values(), &self.pair.observed_after)
    }

    pub fn after(&self) -> (&'a dyn OriginalProjection<D>, Vec<Setting>, &str) {
        (self.pair.current, self.after.values(), &self.pair.observed_until)
    }

    pub fn references(&self, name: Option<&str>) -> Result<Vec<DiagnosticEvidenceRef>> {
        // A folded multi-setting event is backed by the two captures, never an arbitrary row.
        let Some(name) = name else { return Ok(Vec::new()) };
        Ok(vec![
            self.pair.previous.reference(self.before.position(name)?)?,
            self.pair.current.reference(self.after.position(name)?)?,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(name: &str) -> Setting {
        Setting { name: name.into(), value: "on".into(), default_value: None, scope: "server".into() }
    }

    #[test]
    fn settings_positions_are_the_original_row_indices_and_not_projection_or_sorted_indices() {
        let mut rows = Configurations::default();
        rows.record(4, "native", "", "beta", MeasurementScope::Server, setting("Beta")).unwrap();
        rows.record(9, "native", "", "alpha", MeasurementScope::Server, setting("Alpha")).unwrap();
        assert_eq!(rows.values()[0].name, "Alpha");
        assert_eq!(rows.position("ALPHA").unwrap(), 9);
        assert!(rows.position("other").is_err());
        assert_eq!(
            rows.record(10, "native", "", "other", MeasurementScope::Server, setting("BETA")),
            Err(Issue::AmbiguousCatalog)
        );
        assert_eq!(
            rows.record(11, "native", "", "beta", MeasurementScope::Server, setting("Alternative")),
            Err(Issue::AmbiguousCatalog)
        );
        assert_eq!(rows.position("beta").unwrap(), 4);
        assert!(rows.position("Alternative").is_err());
    }

    #[test]
    fn settings_require_a_known_common_roster_including_native_scope() {
        let read = |scope| {
            let mut rows = Configurations::default();
            rows.record(2, "native", "", "alpha", scope, setting("Alpha")).unwrap();
            rows
        };
        let empty = Configurations::default();
        assert!(!empty.has_same_roster(&empty));
        let server = read(MeasurementScope::Server);
        assert!(server.has_same_roster(&read(MeasurementScope::Server)));
        assert!(!server.has_same_roster(&read(MeasurementScope::Database)));
    }
}
