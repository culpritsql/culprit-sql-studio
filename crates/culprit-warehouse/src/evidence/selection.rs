//! One declaration for selecting original families and their independent companion populations.
use super::{Admission, Analysis, catalog::Input};
use culprit_evidence::{analytical::evidence::EvidenceFamily, reader_contract::archive::ArchiveSource};
use culprit_model::{Error, NativeIdentity, Result, error_detail::DeliveryProblem, t, valid_digest};
use culprit_protocol::WarehousePrimary;

#[derive(Debug)]
pub struct ReadPlan {
    pub families: Vec<EvidenceFamily>,
    pub analysis: Option<Analysis>,
    pub population: Option<NativeIdentity>,
    pub companions: CompanionReadPlan,
}

/// Before catalog selection, a host supplies only requested range IDs. The declaration supplies the definition kind.
#[derive(Debug)]
pub struct CompanionReadPlan<Definition = DefinitionRead> {
    pub activity: Option<String>,
    pub compilation_baseline: Option<String>,
    pub cache_baseline: Option<String>,
    pub blocking: Option<String>,
    pub definitions: Option<Definition>,
}

impl<T> Default for CompanionReadPlan<T> {
    fn default() -> Self {
        Self { activity: None, compilation_baseline: None, cache_baseline: None, blocking: None, definitions: None }
    }
}

#[derive(Debug)]
pub struct DefinitionRead {
    pub range: String,
    pub kind: RetainedDefinition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBaseline {
    Compilation,
    CacheEntryMemory,
}

impl RetainedBaseline {
    pub fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        check_primary(
            source,
            match self {
                Self::Compilation => WarehousePrimary::QueryCompilation,
                Self::CacheEntryMemory => WarehousePrimary::CacheEntryMemory,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedDefinition {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

impl RetainedDefinition {
    pub fn for_analysis(analysis: Analysis) -> Option<Self> {
        analysis.inputs().iter().find_map(|input| match input {
            Input::Definitions(kind) => Some(*kind),
            _ => None,
        })
    }

    pub fn family(self) -> EvidenceFamily {
        match self {
            Self::QueryStoreCompilation | Self::QueryStoreRuntime => EvidenceFamily::QueryDefinitions,
            Self::CachedStatement => EvidenceFamily::ObjectDefinitions,
        }
    }

    pub fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        check_primary(
            source,
            match self {
                Self::QueryStoreCompilation => WarehousePrimary::QueryCompilation,
                Self::QueryStoreRuntime => WarehousePrimary::QueryRuntime,
                Self::CachedStatement => WarehousePrimary::CachedStatements,
            },
        )
    }
}

pub(crate) fn check_primary(source: &impl ArchiveSource, required: WarehousePrimary) -> Result<()> {
    if source.companion_primary() == Some(required) { Ok(()) } else { Err(DeliveryProblem::UnsupportedSchema.error()) }
}

impl Analysis {
    /// Resolve a request before loading any credential or opening a recovery namespace.
    pub fn plan(
        self,
        primary: &str,
        population: Option<NativeIdentity>,
        requested: CompanionReadPlan<String>,
    ) -> Result<ReadPlan> {
        let definition_kind = self.check_inputs(primary, population.as_ref(), &requested)?;
        if !valid_digest(primary) {
            return Err(invalid());
        }
        let definitions =
            requested.definitions.zip(definition_kind).map(|(range, kind)| DefinitionRead { range, kind });
        Ok(ReadPlan {
            families: self.families(),
            analysis: Some(self),
            population,
            companions: CompanionReadPlan {
                activity: requested.activity,
                compilation_baseline: requested.compilation_baseline,
                cache_baseline: requested.cache_baseline,
                blocking: requested.blocking,
                definitions,
            },
        })
    }

    fn check_inputs(
        self,
        primary: &str,
        population: Option<&NativeIdentity>,
        requested: &CompanionReadPlan<impl AsRef<str>>,
    ) -> Result<Option<RetainedDefinition>> {
        if let Some(identity) = population {
            if !identity.is_valid() {
                return Err(Error::invalid(t!("cli.scan.workload_population_invalid")));
            }
            if !self.inputs().contains(&Input::Population) {
                return Err(Input::Population.unexpected());
            }
        }
        for (role, range) in requested.ranges() {
            if !self.inputs().contains(&role) {
                return Err(role.unexpected());
            }
            if !valid_digest(range) || range == primary {
                return Err(invalid());
            }
        }
        if self.inputs().contains(&Input::Blocking) && requested.blocking.is_none() {
            return Err(Error::invalid(t!("evidence.cli.maintenance_blocking_required")));
        }
        if let Some(range) = &requested.definitions {
            let kind = RetainedDefinition::for_analysis(self)
                .ok_or_else(|| Error::invalid(t!("evidence.cli.definitions_only")))?;
            let range = range.as_ref();
            if !valid_digest(range)
                || (range == primary && kind != RetainedDefinition::QueryStoreRuntime)
                || requested.ranges().any(|(_, original)| original == range)
            {
                return Err(invalid());
            }
            return Ok(Some(kind));
        }
        Ok(None)
    }
}

impl<D> CompanionReadPlan<D> {
    fn ranges(&self) -> impl Iterator<Item = (Input, &str)> {
        [
            (Input::Activity, self.activity.as_deref()),
            (Input::Baseline(RetainedBaseline::Compilation), self.compilation_baseline.as_deref()),
            (Input::Baseline(RetainedBaseline::CacheEntryMemory), self.cache_baseline.as_deref()),
            (Input::Blocking, self.blocking.as_deref()),
        ]
        .into_iter()
        .filter_map(|(role, range)| range.map(|id| (role, id)))
    }
}

impl AsRef<str> for DefinitionRead {
    fn as_ref(&self) -> &str {
        &self.range
    }
}

impl Input {
    fn unexpected(self) -> Error {
        Error::invalid(match self {
            Self::Population => t!("evidence.cli.population_queries_only"),
            Self::Activity => t!("evidence.cli.activity_page_waits_only"),
            Self::Baseline(RetainedBaseline::Compilation) => t!("evidence.cli.compilation_baseline_only"),
            Self::Baseline(RetainedBaseline::CacheEntryMemory) => t!("evidence.cli.cache_baseline_only"),
            Self::Blocking => t!("evidence.cli.blocking_range_only"),
            Self::Definitions(_) => t!("evidence.cli.definitions_only"),
        })
    }
}

impl CompanionReadPlan {
    fn has_companions(&self) -> bool {
        self.definitions.is_some() || self.ranges().next().is_some()
    }

    fn matches(&self, analysis: Analysis) -> bool {
        self.ranges().all(|(role, _)| analysis.inputs().contains(&role))
            && self
                .definitions
                .as_ref()
                .is_none_or(|selected| RetainedDefinition::for_analysis(analysis) == Some(selected.kind))
    }

    /// The lower-level host API may also select raw families without naming an analysis.
    /// No companion request may combine roles that do not belong to one declared read.
    pub(crate) fn check_read(&self, primary: &str, families: &[EvidenceFamily]) -> Result<()> {
        if !self.has_companions() {
            return Ok(());
        }
        let analysis = Analysis::ALL
            .iter()
            .copied()
            .find(|analysis| analysis.required_families() == families && self.matches(*analysis))
            .ok_or_else(invalid)?;
        analysis.check_inputs(primary, None, self).map(|_| ())
    }
}

impl ReadPlan {
    pub(crate) fn check_selection(&self, primary: &str, families: &[EvidenceFamily]) -> Result<Admission> {
        if self.families != families {
            return Err(invalid());
        }
        let Some(analysis) = self.analysis else {
            if self.population.is_some() || self.companions.has_companions() {
                return Err(invalid());
            }
            return Ok(Admission::Originals);
        };
        if families != analysis.required_families() || !self.companions.matches(analysis) {
            return Err(invalid());
        }
        analysis.check_inputs(primary, self.population.as_ref(), &self.companions)?;
        Ok(analysis.admission())
    }
}

fn invalid() -> Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(test)]
mod tests {
    use super::{Admission, Analysis, CompanionReadPlan, EvidenceFamily, NativeIdentity, RetainedDefinition};
    use culprit_model::plan::digest;

    #[test]
    fn catalog_entries_resolve_to_one_read_and_one_owner_admission() {
        let primary = digest(b"selected-primary");
        let later = digest(b"selected-blocking");
        for analysis in Analysis::ALL {
            let inputs = CompanionReadPlan {
                blocking: (*analysis == Analysis::MaintenanceBlocking).then(|| later.clone()),
                ..Default::default()
            };
            let plan = analysis.plan(&primary, None, inputs).unwrap();
            let order = plan.check_selection(&primary, analysis.required_families()).unwrap();
            assert_eq!(order, analysis.admission());
            assert_eq!(order == Admission::Metadata, *analysis == Analysis::SourceOverhead);
            let request = CompanionReadPlan { blocking: plan.companions.blocking.clone(), ..Default::default() };
            assert_eq!(
                analysis.plan(&primary, Some(NativeIdentity::new("one")), request).is_ok(),
                *analysis == Analysis::Queries
            );
        }
        assert_eq!(Analysis::Compilation.admission(), Admission::Scoped);
        assert_eq!(Analysis::Storage.admission(), Admission::Originals);
        assert!(Analysis::MaintenanceBlocking.plan(&primary, None, CompanionReadPlan::default()).is_err());
    }

    #[test]
    fn direct_host_selection_checks_roles_families_and_original_bindings() {
        let primary = digest(b"primary");
        let requested = CompanionReadPlan {
            compilation_baseline: Some(digest(b"baseline")),
            definitions: Some(digest(b"definitions")),
            ..Default::default()
        };
        let mut plan = Analysis::Compilation.plan(&primary, None, requested).unwrap();
        assert!(plan.companions.check_read(&primary, &plan.families).is_ok());
        assert!(plan.companions.check_read(&primary, &[EvidenceFamily::QueryRuntime]).is_err());
        let supplied = plan.companions.definitions.as_ref().unwrap();
        assert_eq!(supplied.kind, RetainedDefinition::QueryStoreCompilation);
        plan.companions.definitions.as_mut().unwrap().range = plan.companions.compilation_baseline.clone().unwrap();
        assert!(plan.companions.check_read(&primary, &plan.families).is_err());
        plan.companions.definitions.as_mut().unwrap().range = digest(b"definitions");
        plan.companions.definitions.as_mut().unwrap().kind = RetainedDefinition::CachedStatement;
        assert!(plan.companions.check_read(&primary, &plan.families).is_err());
        assert!(plan.check_selection(&primary, &plan.families).is_err());
    }

    #[test]
    fn only_query_runtime_can_select_definitions_from_the_same_range() {
        let primary = digest(b"primary");
        for analysis in Analysis::ALL {
            let requested = CompanionReadPlan { definitions: Some(primary.clone()), ..Default::default() };
            let result = analysis.plan(&primary, None, requested);
            if *analysis == Analysis::PageServerReads {
                let plan = result.unwrap();
                assert!(plan.companions.check_read(&primary, &plan.families).is_ok());
                assert_eq!(plan.families, [EvidenceFamily::QueryRuntime]);
                assert_eq!(plan.companions.definitions.unwrap().kind.family(), EvidenceFamily::QueryDefinitions);
            } else {
                assert!(result.is_err(), "{}", analysis.name());
            }
        }
    }
}
