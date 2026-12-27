//! A settings change needs two native observations that read its group in full. Clock order alone
//! cannot establish a common source, physical owner, or configuration roster.
use super::{
    OriginalProjection,
    catalog::CatalogScope,
    invalid,
    state::{SnapshotEnvelope, SnapshotRow, delivered_sources},
};
use chrono::{DateTime, Utc};
use culprit_model::{
    MeasurementScope, Result, SourceState, catalog::Setting, coverage::StateSourceCoverage,
    derived_diagnosis::DerivedContextIssue as Issue, error_detail::DeliveryProblem, locate_error, time::canonical_time,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, RetainedRecord, SourcePartition, StateSnapshotDescription,
    derived_diagnosis::{DerivedChangeEvaluation, JUDGED_INPUT},
    settings::SettingObservation,
    synthesis_catalog::{CatalogCutoff, CatalogRole},
};
use projection::SettingSource;
use std::collections::{BTreeMap, BTreeSet};

pub mod projection;
pub mod recorded;

struct Candidate<'a, D: RetainedRecord> {
    original: &'a OriginalProjection<'a, D>,
    input: usize,
    until: DateTime<Utc>,
    key: (&'a str, &'a SourcePartition),
    observed_from: &'a str,
    observed_until: &'a str,
}

pub struct Selection<'a, D: RetainedRecord> {
    pair: Option<SettingsPair<'a, D>>,
    issues: Vec<Issue>,
}

struct SettingsPair<'a, D: RetainedRecord> {
    previous: &'a OriginalProjection<'a, D>,
    current: &'a OriginalProjection<'a, D>,
    previous_input: u16,
    current_input: u16,
    observed_after: String,
    observed_until: String,
}

/// Settings share the authenticated catalog candidates and their qualified native owners.
/// The comparison still ends at the primary start, including for a standalone catalog.
pub(super) struct Candidates<'a, D: RetainedRecord> {
    cutoff: CatalogCutoff,
    records: Vec<Candidate<'a, D>>,
    selected: Selection<'a, D>,
}

impl<'a, D: RetainedRecord> Candidates<'a, D> {
    pub(super) fn new(start: &str) -> Result<Self> {
        Ok(Self {
            cutoff: CatalogCutoff::at(start)?,
            records: Vec::new(),
            selected: Selection { pair: None, issues: Vec::new() },
        })
    }

    pub(super) fn consider<Dataset>(
        &mut self,
        input: usize,
        original: &'a OriginalProjection<'a, D>,
        header: &'a StateSnapshotDescription<Dataset>,
        scope: Option<CatalogScope<'a>>,
    ) -> Result<()> {
        let Some(source) = scope else {
            self.selected.issue(Issue::UnqualifiedCatalogScope);
            return Ok(());
        };
        let role = if input == usize::from(JUDGED_INPUT) { CatalogRole::Primary } else { CatalogRole::Companion };
        match self.cutoff.admit(original.collected_until(), role) {
            Ok(until) => self.records.push(Candidate {
                original,
                input,
                until,
                key: (source.name, source.partition),
                observed_from: &header.observed_from,
                observed_until: &header.observed_until,
            }),
            Err(Issue::UnknownCatalogClock) => return Err(locate_error!(invalid())),
            Err(issue) => self.selected.issue(issue),
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Selection<'a, D>> {
        let Self { records: mut candidates, mut selected, .. } = self;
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
}

impl<'a, D: RetainedRecord> Selection<'a, D> {
    fn issue(&mut self, issue: Issue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

impl<'a, Row: RetainedRecord> Selection<'a, Row>
where
    Row::Source: SettingSource,
    SettingObservation: SnapshotRow<Row>,
{
    pub fn compare(mut self, owner: &culprit_model::EngineId) -> ComparisonPlan<'a, Row> {
        let comparison = self.pair.take().and_then(|pair| match pair.compare(owner) {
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

fn time(value: &str) -> Result<DateTime<Utc>> {
    culprit_model::parse_utc_instant(value).map_err(|_| locate_error!(invalid()))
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
    settings: BTreeMap<Vec<u8>, Setting>,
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

    fn values(&self) -> impl Iterator<Item = &Setting> {
        self.settings.values()
    }

    fn position(&self, name: &str) -> Result<usize> {
        self.positions.get(&name.to_ascii_lowercase()).copied().ok_or_else(|| locate_error!(invalid()))
    }
}

impl<'a, Row: RetainedRecord> SettingsPair<'a, Row>
where
    Row::Source: SettingSource,
    SettingObservation: SnapshotRow<Row>,
{
    /// With what the comparison had to leave out.
    fn compare(
        self,
        owner: &culprit_model::EngineId,
    ) -> std::result::Result<(Comparison<'a, Row>, Option<Issue>), Issue> {
        let previous = self.previous.source().target().database().ok_or(Issue::UnqualifiedCatalogScope)?;
        let current = self.current.source().target().database().ok_or(Issue::UnqualifiedCatalogScope)?;
        if previous.engine != *owner || !previous.comparison(current).allows_comparison() {
            return Err(Issue::UnqualifiedCatalogScope);
        }
        let sources = |original| delivered_sources(original).ok_or(Issue::PartialCatalog);
        let groups = ReadByBoth::new(sources(self.previous)?, sources(self.current)?);
        let before = Configurations::read(self.previous, &groups, owner)?;
        let after = Configurations::read(self.current, &groups, owner)?;
        if !before.has_same_roster(&after) {
            return Err(Issue::PartialCatalog);
        }
        Ok((Comparison { pair: self, before, after }, groups.left_out))
    }
}

pub struct ComparisonPlan<'a, D: RetainedRecord> {
    pub comparison: Option<Comparison<'a, D>>,
    pub issues: Vec<Issue>,
}

pub struct Comparison<'a, D: RetainedRecord> {
    pair: SettingsPair<'a, D>,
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
        self.before.values()
    }

    pub fn after(&self) -> impl Iterator<Item = &Setting> {
        self.after.values()
    }

    pub fn bounds(&self) -> (&str, &str) {
        (&self.pair.observed_after, &self.pair.observed_until)
    }

    pub(super) fn database(&self) -> Result<IncidentDatabaseSelector>
    where
        D::Source: SnapshotEnvelope,
    {
        let current = self.pair.current.source().target().database().ok_or_else(|| locate_error!(invalid()))?;
        IncidentDatabaseSelector::from_route(current)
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

    #[test]
    fn only_the_judged_read_can_finish_after_the_start_of_the_analysis() {
        use crate::original_projection::tests::{captured, fixture};
        let saved = fixture(1);
        let original = captured(&saved, 0);
        let header = StateSnapshotDescription {
            dataset: (),
            observed_from: original.collected_from().into(),
            observed_until: original.collected_until().into(),
            records: 0,
            sources: Vec::new(),
        };
        let collect = |input| {
            let scope = CatalogScope { name: "settings", partition: &SourcePartition::Target, owner: None };
            let mut candidates = Candidates::new(original.collected_from()).unwrap();
            candidates.consider(input, &original, &header, Some(scope)).unwrap();
            (candidates.records.len(), candidates.finish().unwrap().issues)
        };
        let judged = usize::from(JUDGED_INPUT);
        assert_eq!(collect(judged), (1, vec![]));
        assert_eq!(collect(judged + 1), (0, vec![Issue::CatalogNotRetainedAsOf]));
    }

    fn setting(name: &str) -> Setting {
        Setting { name: name.into(), value: "on".into(), default_value: None, scope: "server".into() }
    }

    #[test]
    fn settings_positions_are_the_original_row_indices_and_not_projection_or_sorted_indices() {
        let mut rows = Configurations::default();
        rows.record(4, "native", "", "beta", MeasurementScope::Server, setting("Beta")).unwrap();
        rows.record(9, "native", "", "alpha", MeasurementScope::Server, setting("Alpha")).unwrap();
        assert_eq!(rows.values().next().unwrap().name, "Alpha");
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
