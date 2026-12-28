//! One declaration for selecting original families and their independent companion populations.
use super::{Admission, Analysis, catalog::ArchiveRead};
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
        Companion::Baseline(self).check_primary(source)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedDefinition {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

impl RetainedDefinition {
    pub fn family(self) -> EvidenceFamily {
        match self {
            Self::QueryStoreCompilation | Self::QueryStoreRuntime => EvidenceFamily::QueryDefinitions,
            Self::CachedStatement => EvidenceFamily::ObjectDefinitions,
        }
    }

    pub fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        Companion::Definitions(self).check_primary(source)
    }
}

/// Each additional range belongs to one native primary. The portable declaration
/// selects a read, and the authenticated source must prove that same primary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Companion {
    Activity,
    Baseline(RetainedBaseline),
    Blocking,
    Definitions(RetainedDefinition),
}

impl Companion {
    fn primary(self) -> WarehousePrimary {
        match self {
            Self::Activity => WarehousePrimary::PageWaits,
            Self::Baseline(RetainedBaseline::Compilation)
            | Self::Definitions(RetainedDefinition::QueryStoreCompilation) => WarehousePrimary::QueryCompilation,
            Self::Baseline(RetainedBaseline::CacheEntryMemory) => WarehousePrimary::CacheEntryMemory,
            Self::Blocking => WarehousePrimary::MaintenanceProgress,
            Self::Definitions(RetainedDefinition::QueryStoreRuntime) => WarehousePrimary::QueryRuntime,
            Self::Definitions(RetainedDefinition::CachedStatement) => WarehousePrimary::CachedStatements,
        }
    }

    fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        if source.companion_primary() == Some(self.primary()) {
            Ok(())
        } else {
            Err(DeliveryProblem::UnsupportedSchema.error())
        }
    }

    pub(crate) fn bind(self, source: &impl ArchiveSource) -> Result<EvidenceFamily> {
        self.check_primary(source)?;
        Ok(match self {
            Self::Activity | Self::Blocking => EvidenceFamily::ActivityObservations,
            Self::Baseline(_) => EvidenceFamily::OperationalSamples,
            Self::Definitions(kind) => kind.family(),
        })
    }
}

impl Analysis {
    /// Resolve a request before loading any credential or opening a recovery namespace.
    pub fn plan(
        self,
        primary: &str,
        population: Option<NativeIdentity>,
        requested: CompanionReadPlan<String>,
    ) -> Result<ReadPlan> {
        let definition_kind = self.read().check_inputs(primary, population.as_ref(), &requested)?;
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
}

impl ArchiveRead {
    fn accepts(self, role: Companion) -> bool {
        self == Self::Related(role.primary())
    }

    fn definition(self) -> Option<RetainedDefinition> {
        use RetainedDefinition::{CachedStatement, QueryStoreCompilation, QueryStoreRuntime};
        [CachedStatement, QueryStoreCompilation, QueryStoreRuntime]
            .into_iter()
            .find(|kind| self.accepts(Companion::Definitions(*kind)))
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
            if self != Self::QueryHistory {
                return Err(Error::invalid(t!("evidence.cli.population_queries_only")));
            }
        }
        for (role, range) in requested.ranges() {
            if !self.accepts(role) {
                return Err(role.unexpected());
            }
            if !valid_digest(range) || range == primary {
                return Err(invalid());
            }
        }
        if self.accepts(Companion::Blocking) && requested.blocking.is_none() {
            return Err(Error::invalid(t!("evidence.cli.maintenance_blocking_required")));
        }
        if let Some(range) = &requested.definitions {
            let kind = self.definition().ok_or_else(|| Error::invalid(t!("evidence.cli.definitions_only")))?;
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
    fn ranges(&self) -> impl Iterator<Item = (Companion, &str)> {
        [
            (Companion::Activity, self.activity.as_deref()),
            (Companion::Baseline(RetainedBaseline::Compilation), self.compilation_baseline.as_deref()),
            (Companion::Baseline(RetainedBaseline::CacheEntryMemory), self.cache_baseline.as_deref()),
            (Companion::Blocking, self.blocking.as_deref()),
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

impl Companion {
    fn unexpected(self) -> Error {
        Error::invalid(match self {
            Self::Activity => t!("evidence.cli.activity_page_waits_only"),
            Self::Baseline(RetainedBaseline::Compilation) => t!("evidence.cli.compilation_baseline_only"),
            Self::Baseline(RetainedBaseline::CacheEntryMemory) => t!("evidence.cli.cache_baseline_only"),
            Self::Blocking => t!("evidence.cli.blocking_range_only"),
            Self::Definitions(_) => t!("evidence.cli.definitions_only"),
        })
    }
}

impl CompanionReadPlan {
    fn roles(&self) -> impl Iterator<Item = Companion> {
        self.ranges()
            .map(|(role, _)| role)
            .chain(self.definitions.iter().map(|input| Companion::Definitions(input.kind)))
    }

    /// The lower-level host can request raw families without naming an analysis.
    /// The first companion determines a unique primary. All others must agree.
    pub(crate) fn check_read(&self, primary: &str, families: &[EvidenceFamily]) -> Result<()> {
        let Some(role) = self.roles().next() else { return Ok(()) };
        let read = ArchiveRead::Related(role.primary());
        self.validate(read, primary, families, None)
    }

    fn validate(
        &self,
        read: ArchiveRead,
        primary: &str,
        families: &[EvidenceFamily],
        population: Option<&NativeIdentity>,
    ) -> Result<()> {
        if families != read.families() || !self.roles().all(|role| read.accepts(role)) {
            return Err(invalid());
        }
        read.check_inputs(primary, population, self).map(|_| ())
    }
}

impl ReadPlan {
    pub(crate) fn check_selection(&self, primary: &str, families: &[EvidenceFamily]) -> Result<Admission> {
        if self.families != families {
            return Err(invalid());
        }
        let Some(analysis) = self.analysis else {
            if self.population.is_some() || self.companions.roles().next().is_some() {
                return Err(invalid());
            }
            return Ok(Admission::Originals);
        };
        self.companions.validate(analysis.read(), primary, families, self.population.as_ref())?;
        Ok(analysis.admission())
    }
}

fn invalid() -> Error {
    DeliveryProblem::InvalidContract.error()
}

#[cfg(test)]
mod tests {
    use super::{
        Admission, Analysis, CompanionReadPlan, EvidenceFamily, NativeIdentity, RetainedDefinition, WarehousePrimary,
    };
    use crate::evidence::catalog::ArchivedReport;
    use culprit_model::plan::digest;

    const PAGE_WAITS: Analysis = Analysis::Report(ArchivedReport {
        name: "page-waits",
        family: EvidenceFamily::OperationalSamples,
        primary: Some(WarehousePrimary::PageWaits),
    });
    const CACHE_ENTRY_MEMORY: Analysis = Analysis::Report(ArchivedReport {
        name: "cache-entry-memory",
        family: EvidenceFamily::OperationalSamples,
        primary: Some(WarehousePrimary::CacheEntryMemory),
    });
    const COMPLETED_SPILLS: Analysis = Analysis::Report(ArchivedReport {
        name: "completed-spills",
        family: EvidenceFamily::OperationalSamples,
        primary: Some(WarehousePrimary::CachedStatements),
    });
    const COMPILATION: Analysis = Analysis::Report(ArchivedReport {
        name: "compilation",
        family: EvidenceFamily::OperationalSamples,
        primary: Some(WarehousePrimary::QueryCompilation),
    });
    const PAGE_SERVER_READS: Analysis = Analysis::Report(ArchivedReport {
        name: "page-server-reads",
        family: EvidenceFamily::QueryRuntime,
        primary: Some(WarehousePrimary::QueryRuntime),
    });

    #[test]
    fn catalog_entries_resolve_to_one_read_and_one_owner_admission() {
        let primary = digest(b"selected-primary");
        let later = digest(b"selected-blocking");
        for analysis in Analysis::OWN {
            let inputs = CompanionReadPlan {
                blocking: (*analysis == Analysis::MaintenanceBlocking).then(|| later.clone()),
                ..Default::default()
            };
            let plan = analysis.plan(&primary, None, inputs).unwrap();
            let order = plan.check_selection(&primary, &analysis.families()).unwrap();
            assert_eq!(order, analysis.admission());
            assert_eq!(order == Admission::Metadata, *analysis == Analysis::SourceOverhead);
            let request = CompanionReadPlan { blocking: plan.companions.blocking.clone(), ..Default::default() };
            assert_eq!(
                analysis.plan(&primary, Some(NativeIdentity::new("one")), request).is_ok(),
                *analysis == Analysis::Queries
            );
        }
        assert_eq!(COMPILATION.admission(), Admission::Scoped);
        assert_eq!(Analysis::ConnectionOutcomes.admission(), Admission::Originals);
        assert!(Analysis::MaintenanceBlocking.plan(&primary, None, CompanionReadPlan::default()).is_err());
    }

    #[test]
    fn only_a_declared_pair_can_share_one_operational_read() {
        let primary = digest(b"primary");
        let report_candidates = [PAGE_WAITS, CACHE_ENTRY_MEMORY, COMPLETED_SPILLS, COMPILATION];
        for (analysis, requested) in [
            (PAGE_WAITS, CompanionReadPlan { activity: Some(digest(b"activity")), ..Default::default() }),
            (
                Analysis::MaintenanceBlocking,
                CompanionReadPlan { blocking: Some(digest(b"blocking")), ..Default::default() },
            ),
            (CACHE_ENTRY_MEMORY, CompanionReadPlan { cache_baseline: Some(digest(b"cache")), ..Default::default() }),
            (COMPLETED_SPILLS, CompanionReadPlan { definitions: Some(digest(b"statement")), ..Default::default() }),
            (
                COMPILATION,
                CompanionReadPlan {
                    compilation_baseline: Some(digest(b"baseline")),
                    definitions: Some(digest(b"query")),
                    ..Default::default()
                },
            ),
        ] {
            let mut plan = analysis.plan(&primary, None, requested).unwrap();
            assert_eq!(plan.families, [EvidenceFamily::OperationalSamples]);
            plan.companions.check_read(&primary, &plan.families).unwrap();
            for candidate in Analysis::OWN.iter().copied().chain(report_candidates) {
                plan.analysis = Some(candidate);
                assert_eq!(
                    plan.check_selection(&primary, &plan.families).is_ok(),
                    candidate == analysis,
                    "{analysis:?} with {candidate:?}"
                );
            }
            if analysis == PAGE_WAITS {
                plan.companions.cache_baseline = Some(digest(b"other-cache"));
            } else {
                plan.companions.activity = Some(digest(b"other-activity"));
            }
            assert!(plan.companions.check_read(&primary, &plan.families).is_err());
        }
    }

    #[test]
    fn direct_host_selection_checks_roles_families_and_original_bindings() {
        let primary = digest(b"primary");
        let requested = CompanionReadPlan {
            compilation_baseline: Some(digest(b"baseline")),
            definitions: Some(digest(b"definitions")),
            ..Default::default()
        };
        let mut plan = COMPILATION.plan(&primary, None, requested).unwrap();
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
        for analysis in Analysis::OWN.iter().copied().chain([PAGE_WAITS, PAGE_SERVER_READS]) {
            let requested = CompanionReadPlan { definitions: Some(primary.clone()), ..Default::default() };
            let result = analysis.plan(&primary, None, requested);
            if analysis == PAGE_SERVER_READS {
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
