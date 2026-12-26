//! SQL Server decides which original each analysis accepts and how it can be retained.
//! Most historical evidence keeps its own native scope even if the current database changed.
use super::{CapturedScanEvidence, Operational, RegisteredRead, ScanAttachment, Snapshot};
use crate::{LocalCaptureAnalysisKind as Kind, LocalCapturedAnalysis, MssqlCapturedAnalysis as Mssql};
use culprit_core::{
    LocalSnapshotReport,
    analysis::labelled,
    facts::mssql::{catalog::indexes, operations, resources, scan},
    local_capture_analysis::{MssqlCaptureAnalysis as Analysis, MssqlSnapshotReport},
    telemetry::{
        CachedRuntimeRead, CapturedManagedInstanceResourceRead, CapturedOperationalRead, CapturedPoolSettingsRead,
        NativeDataset, RecordedManagedInstanceResourceRead, RecordedOperationalRead, RecordedPoolSettingsRead,
    },
};
use culprit_model::{Engine, error::Result, error_detail::DeliveryProblem};
use culprit_mssql_portable::capture::{LabelledSection, MssqlChangeCaptureFamily};
use culprit_native_collector::collector::outbox::CompletedSnapshot;
use culprit_portable_roster::engine_ids;
use culprit_protocol::DatasetFields;

fn require_valid(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or_else(|| DeliveryProblem::InvalidContract.error())
}

fn require_empty<T>(slot: Option<T>) -> Result<()> {
    slot.is_none().then_some(()).ok_or_else(|| DeliveryProblem::Conflict.error())
}

/// Saved singletons accepting an exact repeat can never replace a different or withheld original.
fn retain_unchanged<T: PartialEq>(
    snapshot: &mut Snapshot,
    original: T,
    current: fn(&Snapshot) -> Option<&T>,
    store: fn(&mut Snapshot, Option<Box<T>>) -> Result<()>,
) -> Result<()> {
    match current(snapshot) {
        Some(saved) if saved == &original => Ok(()),
        Some(_) => Err(DeliveryProblem::Conflict.error()),
        None => store(snapshot, Some(Box::new(original))),
    }
}

pub(in crate::scan) const PROCESS_CPU: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| {
        require_valid(resources::processor_capture::ProcessorRead::ProcessCpu.matches_source(&read.description))?;
        resources::instance::report::original::explain_captured(read).map(drop)
    },
    append: |snapshot, read| scan::SavedOriginals::ProcessCpu.append(snapshot, read),
};

pub(super) const NUMA_NODES: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| {
        require_valid(resources::processor_capture::ProcessorRead::NumaNodes.matches_source(&read.description))?;
        resources::instance::report::original::explain_captured(read).map(drop)
    },
    append: |snapshot, read| scan::SavedOriginals::NumaNodes.append(snapshot, read),
};

pub(in crate::scan) const INDEXED_VIEWS: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| indexes::indexed_views_report::explain_capture(read).map(drop),
    append: |snapshot, read| scan::SavedOriginals::IndexedViews.append(snapshot, read),
};

pub(in crate::scan) const INDEX_CONFIGURATION: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| indexes::configuration_report::explain_capture::<_, NativeDataset>(read).map(drop),
    append: |snapshot, read| scan::SavedOriginals::IndexConfigurations.append(snapshot, read),
};

pub(super) const CDC: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| operations::change_capture::validate_capture(read, MssqlChangeCaptureFamily::Cdc),
    append: |snapshot, read| scan::append_change_capture(snapshot, MssqlChangeCaptureFamily::Cdc, read),
};

pub(super) const CHANGE_FEED: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| operations::change_capture::validate_capture(read, MssqlChangeCaptureFamily::ChangeFeed),
    append: |snapshot, read| scan::append_change_capture(snapshot, MssqlChangeCaptureFamily::ChangeFeed, read),
};

pub(in crate::scan) const TABLE_MEMORY: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| operations::table_memory::explain_capture(read).map(drop),
    append: |snapshot, read| scan::SavedOriginals::TableMemory.append(snapshot, read),
};

pub(in crate::scan) const FULL_TEXT_POPULATIONS: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, _| operations::full_text_populations::explain_capture(read).map(drop),
    append: |snapshot, read| scan::SavedOriginals::FullTextPopulations.append(snapshot, read),
};

pub(in crate::scan) const DATABASE_PERFORMANCE_COUNTERS: Operational = Operational {
    engine: engine_ids::MSSQL,
    validate: |read, owner| resources::performance::report::explain_database_captured(read, owner).map(drop),
    append: |snapshot, read| {
        require_empty(scan::database_performance_counters(snapshot))?;
        // Never join the independent original into the current scan's shared counters or grading.
        scan::set_database_performance_counters(snapshot, Some(RecordedOperationalRead::Captured { read }))
    },
};

pub(in crate::scan) const CACHED_RUNTIME: RegisteredRead<CachedRuntimeRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| require_valid(read.is_captured() && read.is_valid()),
    append: |snapshot, read| {
        require_empty(scan::cached_runtime(snapshot))?;
        require_valid(snapshot.matches_captured_database(&read.description.target))?;
        scan::set_cached_runtime(snapshot, Some(read))
    },
};

pub(crate) const MANAGED_INSTANCE_RESOURCES: RegisteredRead<CapturedManagedInstanceResourceRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| read.verified_rows().map(drop),
    append: |snapshot, read| {
        retain_unchanged(
            snapshot,
            RecordedManagedInstanceResourceRead::Captured { read },
            scan::managed_instance_resources,
            scan::set_managed_instance_resources,
        )
    },
};

/// A saved read, with the section it was saved for. Two sections can come from captures of the same kind.
struct SectionRead {
    section: LabelledSection,
    read: Box<CapturedOperationalRead>,
}

const SECTION: RegisteredRead<SectionRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |saved, _| labelled::explain_captured(saved.section, &*saved.read).map(drop),
    append: |snapshot, saved| labelled::attach_section(snapshot, saved.section, saved.read),
};

fn section_evidence(captured: LocalCapturedAnalysis, owner: Engine) -> Result<CapturedScanEvidence> {
    match captured {
        LocalCapturedAnalysis::Mssql(Mssql::PoolSettings(pool)) => POOL_SETTINGS.admit(owner, pool.into_read()),
        LocalCapturedAnalysis::Snapshot(snapshot) => {
            let &LocalSnapshotReport::Mssql(MssqlSnapshotReport::Section { section, .. }) = snapshot.report() else {
                return Err(DeliveryProblem::InvalidContract.error());
            };
            SECTION.admit(owner, Box::new(SectionRead { section, read: snapshot.into_read() }))
        }
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

pub(in crate::scan) fn completed_section(
    section: LabelledSection,
    captured: CompletedSnapshot,
    owner: Engine,
) -> Result<CapturedScanEvidence> {
    if labelled::labelled(section).dataset == DatasetFields::Settings {
        return POOL_SETTINGS.admit(owner, Box::new(captured.into_pool_settings_read()?));
    }
    let read = Box::new(captured.into_operational_read()?.into_read());
    SECTION.admit(owner, Box::new(SectionRead { section, read }))
}

pub(crate) const POOL_SETTINGS: RegisteredRead<CapturedPoolSettingsRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| labelled::explain_captured(LabelledSection::PoolSettings, read).map(drop),
    append: |snapshot, read| {
        retain_unchanged(
            snapshot,
            RecordedPoolSettingsRead::Captured { read },
            scan::pool_settings,
            scan::set_pool_settings,
        )
    },
};

/// An option of the scan command that names a saved section, and the catalog key of its help.
pub struct SectionOption {
    pub name: &'static str,
    pub help: &'static str,
    pub attachment: ScanAttachment,
}

impl ScanAttachment {
    pub const DATABASE_PERFORMANCE_COUNTERS: Self =
        Self::new(Kind::Mssql(Analysis::PerformanceCounters), |capture, owner| {
            DATABASE_PERFORMANCE_COUNTERS.local(capture, owner)
        });
    pub const TABLE_MEMORY: Self =
        Self::new(Kind::Mssql(Analysis::TableMemory), |capture, owner| TABLE_MEMORY.local(capture, owner));
    pub const FULL_TEXT_POPULATIONS: Self = Self::new(Kind::Mssql(Analysis::FullTextPopulations), |capture, owner| {
        FULL_TEXT_POPULATIONS.local(capture, owner)
    });
    pub const NUMA_NODES: Self =
        Self::new(Kind::Mssql(Analysis::InstanceResources), |capture, owner| NUMA_NODES.local(capture, owner));
    pub const CHANGE_DATA_CAPTURE: Self =
        Self::new(Kind::Mssql(Analysis::Cdc), |capture, owner| CDC.local(capture, owner));
    pub const CHANGE_FEED: Self =
        Self::new(Kind::Mssql(Analysis::ChangeFeed), |capture, owner| CHANGE_FEED.local(capture, owner));
    /// A saved read of labels and values. Which ones a scan takes, and when, is in the engine's table.
    pub const fn section(section: LabelledSection) -> Self {
        Self::new(Kind::Mssql(Analysis::Section(section)), section_evidence)
    }

    pub fn section_options() -> impl Iterator<Item = SectionOption> {
        LabelledSection::ALL.iter().filter_map(|&section| match labelled::labelled(section).attach {
            labelled::Attach::Refused => None,
            labelled::Attach::Allowed { option, help, .. } => {
                Some(SectionOption { name: option, help, attachment: Self::section(section) })
            }
        })
    }
    pub const MANAGED_INSTANCE_RESOURCES: Self =
        Self::new(Kind::Mssql(Analysis::ManagedInstanceResources), |capture, owner| {
            let LocalCapturedAnalysis::Mssql(Mssql::ManagedInstanceResources(resources)) = capture else {
                return Err(DeliveryProblem::InvalidContract.error());
            };
            MANAGED_INSTANCE_RESOURCES.admit(owner, resources.into_read())
        });
}
