use culprit_model::finding::DashboardSignalSlot;
use culprit_model::{
    Engine, EngineOwners, EngineRefusal, Environment, GenericSection, JobEntryRow, JobsSection, Metric, OwnerVisitor,
    Result, SectionProvenance, ServerInfo, SnapshotBase, UtcInstant, parse_utc_instant,
};

/// Positive configuration cases selected by the owner from a qualified settings read.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ConfigCase {
    WorkloadCaptureOff,
    WorkloadCaptureReadOnly { reason: u64, remedy: CaptureModeRemedy, maximum_mib: Option<f64> },
    WorkloadCaptureNearlyFull { used_mib: f64, maximum_mib: f64 },
    WorkloadCaptureAll { statements: Option<f64> },
    WorkloadWaitCaptureOff,
}

impl ConfigCase {
    fn is_valid(&self) -> bool {
        let measured = |value: f64| value.is_finite() && value >= 0.0;
        match *self {
            Self::WorkloadCaptureOff | Self::WorkloadWaitCaptureOff => true,
            Self::WorkloadCaptureReadOnly { maximum_mib, .. } => maximum_mib.is_none_or(measured),
            Self::WorkloadCaptureNearlyFull { used_mib, maximum_mib } => {
                measured(used_mib) && measured(maximum_mib) && maximum_mib > 0.0
            }
            Self::WorkloadCaptureAll { statements } => statements.is_none_or(measured),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CaptureModeRemedy {
    Room,
    AutomaticCapture,
    Disk,
    Wait,
}

#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DashboardSignal {
    pub slot: DashboardSignalSlot,
    pub metrics: Vec<Metric>,
}

/// Carries the origin projected by the owner from the qualified input receipt.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Contributed<T> {
    provenance: SectionProvenance,
    value: T,
}

impl<T> Contributed<T> {
    pub fn new(provenance: SectionProvenance, value: T) -> Self {
        Self { provenance, value }
    }
}

/// The composition root supplies only contributions actually established for this acquisition.
#[derive(Clone, Debug, Default, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Contributions {
    pub config_cases: Option<Contributed<Vec<ConfigCase>>>,
    pub dashboard: Option<Contributed<Vec<DashboardSignal>>>,
    pub jobs: Option<JobsSection<JobEntryRow>>,
    pub sections: Vec<GenericSection>,
}

impl Contributions {
    fn measurements_are_valid(&self) -> bool {
        self.config_cases.as_ref().is_none_or(|slot| slot.value.iter().all(ConfigCase::is_valid))
            && self.dashboard.as_ref().is_none_or(|slot| {
                slot.value.iter().flat_map(|signal| &signal.metrics).all(|metric| metric.value.is_finite())
            })
    }
}

pub struct Scan<'s> {
    base: &'s SnapshotBase,
    engine: Engine,
    contributions: &'s Contributions,
}

impl<'s> Scan<'s> {
    /// The caller admits the saved graph and supplies a roster-issued handle for the root.
    /// Contributions must originate in the paired acquisition before a check can see them.
    pub fn open(base: &'s SnapshotBase, engine: Engine, contributions: &'s Contributions) -> Result<Self> {
        let claims = OwnerVisitor::collect(contributions).map_err(|_| EngineRefusal::InvalidSource)?;
        Self::check_origins(base, contributions)?;
        if base.fields().server.engine != engine.id() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let owner = engine.id();
        claims.admit(
            |id| if *id == owner { Ok(()) } else { Err(EngineRefusal::InvalidSource) },
            || EngineRefusal::InvalidSource,
        )?;
        Ok(Self { base, engine, contributions })
    }

    /// Check acquisition structure before resolving any engine named in the input.
    pub fn check_origins(base: &SnapshotBase, contributions: &Contributions) -> Result<()> {
        if !contributions.measurements_are_valid()
            || !Self::origins(contributions).all(|origin| Self::matches_origin(base, origin))
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(())
    }

    fn origins(slots: &Contributions) -> impl Iterator<Item = &SectionProvenance> {
        slots
            .config_cases
            .iter()
            .map(|slot| &slot.provenance)
            .chain(slots.dashboard.iter().map(|slot| &slot.provenance))
            .chain(slots.jobs.iter().map(|section| &section.header.provenance))
            .chain(slots.sections.iter().map(|section| &section.header.provenance))
    }

    fn matches_origin(base: &SnapshotBase, origin: &SectionProvenance) -> bool {
        let fields = base.fields();
        origin.engine == fields.server.engine
            && origin.scan_id == fields.id
            && origin.database == fields.identity
            && parse_utc_instant(origin.taken_at.as_str()).is_ok_and(|taken_at| {
                parse_utc_instant(fields.taken_at.as_str()).is_ok_and(|scan_time| taken_at == scan_time)
            })
    }

    pub fn base(&self) -> &'s SnapshotBase {
        self.base
    }
    pub fn engine(&self) -> Engine {
        self.engine
    }
    pub fn server(&self) -> &'s ServerInfo {
        &self.base.fields().server
    }
    pub fn environment(&self) -> Environment {
        self.base.fields().environment
    }
    pub fn taken_at(&self) -> &'s UtcInstant {
        &self.base.fields().taken_at
    }

    pub fn config_cases(&self) -> Option<&'s [ConfigCase]> {
        self.contributions.config_cases.as_ref().map(|slot| slot.value.as_slice())
    }

    pub fn dashboard_signals(&self) -> Option<&'s [DashboardSignal]> {
        self.contributions.dashboard.as_ref().map(|slot| slot.value.as_slice())
    }

    pub fn jobs(&self) -> Option<&'s JobsSection<JobEntryRow>> {
        self.contributions.jobs.as_ref()
    }

    pub fn sections(&self) -> &'s [GenericSection] {
        &self.contributions.sections
    }
}
