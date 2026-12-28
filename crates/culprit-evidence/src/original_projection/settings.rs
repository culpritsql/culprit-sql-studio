//! A settings change needs two native observations that read its group in full. Clock order alone
//! cannot establish a common source, physical owner, or configuration roster.
use super::{
    catalog::pair::{CatalogPair, SelectedPair},
    invalid,
    state::{SnapshotEnvelope, SnapshotRow, delivered_sources},
};
use culprit_model::{
    MeasurementScope, Result, SourceState, catalog::Setting, coverage::StateSourceCoverage,
    derived_diagnosis::DerivedContextIssue as Issue, locate_error,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, RetainedRecord, derived_diagnosis::DerivedChangeEvaluation,
    settings::SettingObservation,
};
use projection::SettingSource;
use std::collections::{BTreeMap, BTreeSet};

pub mod projection;
pub mod recorded;

impl<'a, Row: RetainedRecord> SelectedPair<'a, Row>
where
    Row::Source: SettingSource,
    SettingObservation: SnapshotRow<Row>,
{
    pub fn compare_settings(mut self, owner: &culprit_model::EngineId) -> ComparisonPlan<'a, Row> {
        let comparison = self.pair.take().and_then(|pair| match pair.compare_settings(owner) {
            Ok((valid, left_out)) => {
                left_out.into_iter().for_each(|issue| self.issue(issue));
                Some(valid)
            }
            Err(issue) => {
                self.issue(issue);
                None
            }
        });
        ComparisonPlan { comparison, issues: self.issues }
    }
}

/// The groups of settings that both captures read in full. One that either of them couldn't read says nothing about a
/// change, and the others still do.
struct ReadByBoth<'a> {
    groups: BTreeSet<&'a str>,
    left_out: Option<Issue>,
}

impl<'a> ReadByBoth<'a> {
    fn new(previous: &'a [StateSourceCoverage], current: &'a [StateSourceCoverage]) -> Self {
        let read = |sources: &'a [StateSourceCoverage]| -> BTreeSet<&'a str> {
            sources.iter().filter(|group| group.fully_observed()).map(|group| group.source.as_str()).collect()
        };
        let groups = &read(previous) & &read(current);
        let mut expected = previous.iter().chain(current).filter(|group| group.state != SourceState::NotApplicable);
        let left_out = expected.any(|group| !groups.contains(group.source.as_str())).then_some(Issue::PartialCatalog);
        Self { groups, left_out }
    }

    fn contains(&self, group: &str) -> bool {
        self.groups.contains(group)
    }
}

#[derive(Default)]
struct Configurations {
    // Preserve the published stable ordering of source, namespace, native name and scope.
    settings: BTreeMap<Vec<u8>, Option<Setting>>,
    positions: BTreeMap<String, usize>,
}

impl Configurations {
    fn record(
        &mut self,
        position: usize,
        source: &str,
        namespace: &str,
        name: &str,
        scope: MeasurementScope,
        setting: Option<Setting>,
    ) -> std::result::Result<(), Issue> {
        let key = serde_json::to_vec(&(source, namespace, name, scope)).map_err(|_| Issue::PartialCatalog)?;
        if self.settings.contains_key(&key) {
            return Err(Issue::AmbiguousCatalog);
        }
        if let Some(value) = &setting {
            let projected = value.name.to_ascii_lowercase();
            if self.positions.contains_key(&projected) {
                return Err(Issue::AmbiguousCatalog);
            }
            self.positions.insert(projected, position);
        }
        self.settings.insert(key, setting);
        Ok(())
    }

    fn has_same_roster(&self, other: &Self) -> bool {
        !self.settings.is_empty() && self.settings.keys().eq(other.settings.keys())
    }

    fn comparison_gap(&self, other: &Self) -> std::result::Result<Option<Issue>, Issue> {
        if !self.has_same_roster(other) {
            return Err(Issue::PartialCatalog);
        }
        let measured = self.measured_with(other).count();
        if measured == 0 {
            return Err(Issue::PartialCatalog);
        }
        Ok((measured < self.settings.len()).then_some(Issue::PartialCatalog))
    }

    // Compare the same native keys in the same order. An unmeasured row
    // stays in both rosters but cannot enter either side of the diff.
    fn measured_with<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a Setting> {
        self.settings.iter().filter_map(|(key, value)| {
            other.settings.get(key)?.as_ref()?;
            value.as_ref()
        })
    }

    fn position(&self, name: &str) -> Result<usize> {
        self.positions.get(&name.to_ascii_lowercase()).copied().ok_or_else(|| locate_error!(invalid()))
    }
}

impl<'a, Row: RetainedRecord> CatalogPair<'a, Row>
where
    Row::Source: SettingSource,
    SettingObservation: SnapshotRow<Row>,
{
    /// With what the comparison had to leave out.
    fn compare_settings(
        self,
        owner: &culprit_model::EngineId,
    ) -> std::result::Result<(Comparison<'a, Row>, Option<Issue>), Issue> {
        self.require_database(owner)?;
        let sources = |original| delivered_sources(original).ok_or(Issue::PartialCatalog);
        let groups = ReadByBoth::new(sources(self.previous)?, sources(self.current)?);
        let before = Configurations::read(self.previous, &groups, owner)?;
        let after = Configurations::read(self.current, &groups, owner)?;
        let missing = before.comparison_gap(&after)?;
        Ok((Comparison { pair: self, before, after }, groups.left_out.or(missing)))
    }
}

pub struct ComparisonPlan<'a, D: RetainedRecord> {
    pub comparison: Option<Comparison<'a, D>>,
    pub issues: Vec<Issue>,
}

pub struct Comparison<'a, D: RetainedRecord> {
    pair: CatalogPair<'a, D>,
    before: Configurations,
    after: Configurations,
}

impl<'a, D: RetainedRecord> Comparison<'a, D> {
    pub fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::Settings {
            previous_input: self.pair.previous_input,
            current_input: self.pair.current_input,
            observed_after: self.pair.observed_after.clone(),
            observed_until: self.pair.observed_until.clone(),
        }
    }

    pub fn before(&self) -> impl Iterator<Item = &Setting> {
        self.before.measured_with(&self.after)
    }

    pub fn after(&self) -> impl Iterator<Item = &Setting> {
        self.after.measured_with(&self.before)
    }

    pub fn bounds(&self) -> (&str, &str) {
        (&self.pair.observed_after, &self.pair.observed_until)
    }

    pub(super) fn database(&self) -> Result<IncidentDatabaseSelector>
    where
        D::Source: SnapshotEnvelope,
    {
        self.pair.database()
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
        rows.record(4, "native", "", "beta", MeasurementScope::Server, Some(setting("Beta"))).unwrap();
        rows.record(9, "native", "", "alpha", MeasurementScope::Server, Some(setting("Alpha"))).unwrap();
        assert_eq!(rows.measured_with(&rows).next().unwrap().name, "Alpha");
        assert_eq!(rows.position("ALPHA").unwrap(), 9);
        assert!(rows.position("other").is_err());
        assert_eq!(
            rows.record(10, "native", "", "other", MeasurementScope::Server, Some(setting("BETA"))),
            Err(Issue::AmbiguousCatalog)
        );
        assert_eq!(
            rows.record(11, "native", "", "beta", MeasurementScope::Server, Some(setting("Alternative"))),
            Err(Issue::AmbiguousCatalog)
        );
        assert_eq!(rows.position("beta").unwrap(), 4);
        assert!(rows.position("Alternative").is_err());
    }

    #[test]
    fn a_group_that_one_of_two_captures_did_not_read_costs_only_its_own_settings() {
        use culprit_model::{ErrorCode, coverage::SourcePart};
        let read = |name: &str| StateSourceCoverage::collected(name.into(), 2);
        let denied = |name: &str| StateSourceCoverage::unavailable(name.into(), ErrorCode::PermissionDenied, None);
        let cut = read("server").with_part(Some(SourcePart::FirstRows { of: None }));
        let absent = StateSourceCoverage::not_applicable("server".into());
        let whole = [read("database"), read("server")];
        for (case, other, both, left_out) in [
            ("read", vec![read("database"), read("server")], vec!["database", "server"], false),
            (
                "empty",
                vec![read("database"), StateSourceCoverage::collected("server".into(), 0)],
                vec!["database", "server"],
                false,
            ),
            ("denied", vec![read("database"), denied("server")], vec!["database"], true),
            ("cut", vec![read("database"), cut], vec!["database"], true),
            ("came or went", vec![read("database"), absent.clone()], vec!["database"], true),
            ("not asked", vec![read("database")], vec!["database"], true),
            ("nothing", vec![denied("database"), denied("server")], vec![], true),
        ] {
            for (before, after) in [(&whole[..], &other[..]), (&other[..], &whole[..])] {
                let groups = ReadByBoth::new(before, after);
                assert_eq!(groups.groups.iter().copied().collect::<Vec<_>>(), both, "{case}");
                assert_eq!(groups.left_out, left_out.then_some(Issue::PartialCatalog), "{case}");
            }
        }
        // A group that this service doesn't have isn't missing.
        let without = [read("database"), absent];
        assert_eq!(ReadByBoth::new(&without, &without).left_out, None);
    }

    #[test]
    fn only_settings_measured_on_both_sides_can_advance_the_comparison() {
        let read = |first: bool, second: bool| {
            let mut rows = Configurations::default();
            for (position, (name, measured)) in [("mode", first), ("threshold", second)].into_iter().enumerate() {
                rows.record(position, "native", "", name, MeasurementScope::Database, measured.then(|| setting(name)))
                    .unwrap();
            }
            rows
        };
        let complete = read(true, true);
        let mode_only = read(true, false);
        assert_eq!(complete.comparison_gap(&complete), Ok(None));
        assert_eq!(mode_only.comparison_gap(&read(false, true)), Err(Issue::PartialCatalog));
        assert_eq!(mode_only.comparison_gap(&Configurations::default()), Err(Issue::PartialCatalog));
        for (before, after) in [(&mode_only, &complete), (&complete, &mode_only), (&mode_only, &mode_only)] {
            assert_eq!(before.comparison_gap(after), Ok(Some(Issue::PartialCatalog)));
            let names = before.measured_with(after).map(|row| row.name.as_str()).collect::<Vec<_>>();
            assert_eq!(names, ["mode"]);
        }
    }

    #[test]
    fn settings_require_a_known_common_roster_including_native_scope() {
        let read = |scope| {
            let mut rows = Configurations::default();
            rows.record(2, "native", "", "alpha", scope, Some(setting("Alpha"))).unwrap();
            rows
        };
        let empty = Configurations::default();
        assert!(!empty.has_same_roster(&empty));
        let server = read(MeasurementScope::Server);
        assert!(server.has_same_roster(&read(MeasurementScope::Server)));
        assert!(!server.has_same_roster(&read(MeasurementScope::Database)));
    }
}
