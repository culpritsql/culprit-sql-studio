//! One row per dataset, for what the collection path and the checks have to know about it.
use super::{DatabaseAnalysis, IncidentFamily, LocalResourceRead, MssqlDataset, UnscopedRead};
use crate::reads::{DeclaredRead, datasets_of_reads};
use crate::resources::processor_capture::ProcessorRead;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{TelemetryStream, saved_scan::ScanUse};

/// Every column is required, so a new dataset answers each question before it compiles.
pub struct DatasetFacts {
    /// The first stream carries the counted rows.
    pub streams: &'static [TelemetryStream],
    /// Whom a request without an input may name.
    pub plain_subject: PlainSubject,
    /// Whether a capture can stand without an input or a native scope.
    pub plain_capture: bool,
    pub unscoped: Unscoped,
    pub commit_point: bool,
    pub local: Option<LocalResourceRead>,
    pub incident: Option<IncidentFamily>,
    /// What the checks do with a capture of it.
    pub scan: ScanUse<DatabaseAnalysis>,
}

pub enum PlainSubject {
    Any,
    Database,
    Instance,
    Nobody,
}

pub enum Unscoped {
    Always(UnscopedRead),
    /// The read answers one question, so a plain snapshot of it is refused.
    NeedsInput,
    /// A pool's counters come with the authority that proves the pool.
    RefusedForPool,
}

pub const SAMPLES: &[TelemetryStream] = &[TelemetryStream::OperationalSamples];

pub(super) fn row(dataset: MssqlDataset) -> DatasetFacts {
    DeclaredRead::of(dataset).map_or_else(|| written_here(dataset), DeclaredRead::facts)
}

/// The datasets whose reads have no row in the table yet.
fn written_here(dataset: MssqlDataset) -> DatasetFacts {
    match dataset {
        datasets_of_reads!() => unreachable!("the read has them"),
        MssqlDataset::CompilerAdmission | MssqlDataset::WorkerStarvation | MssqlDataset::CurrentExecutionProfile => {
            DatasetFacts {
                streams: SAMPLES,
                plain_subject: PlainSubject::Any,
                plain_capture: true,
                unscoped: Unscoped::NeedsInput,
                commit_point: false,
                local: None,
                incident: None,
                scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            }
        }
        MssqlDataset::ColumnstoreRowgroups | MssqlDataset::TableMemory | MssqlDataset::FullTextPopulations => {
            DatasetFacts {
                streams: SAMPLES,
                plain_subject: PlainSubject::Nobody,
                plain_capture: true,
                unscoped: Unscoped::NeedsInput,
                commit_point: false,
                local: None,
                incident: None,
                scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
            }
        }
        MssqlDataset::BlockingStatements
        | MssqlDataset::CacheEntryMemory
        | MssqlDataset::PageWaitWriters
        | MssqlDataset::PageTaskHolders => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Nobody,
            plain_capture: false,
            unscoped: Unscoped::NeedsInput,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::PageWaitTargets => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: false,
            unscoped: Unscoped::NeedsInput,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::CurrentRequestMemory => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::TaskSpace => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            commit_point: false,
            local: Some(LocalResourceRead::Measurement),
            incident: Some(IncidentFamily::TaskSpace),
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::MemoryFailures => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: false,
            local: None,
            incident: Some(IncidentFamily::MemoryFailures),
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::QueryCompilation => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: false,
            local: None,
            incident: None,
            // It counts finished compilations. How many requests wait to compile is in the activity captures, and
            // those open an incident for it.
            scan: ScanUse::Read(DatabaseAnalysis::Compilations),
        },
        MssqlDataset::HyperscaleLogComponents => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Database,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: true,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::DatabasePerformanceCounters => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: true,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::SuspectPages => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::DamagedPages),
        },
        MssqlDataset::BackupHistory => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::LastFullBackup),
        },
        MssqlDataset::ProcessCpu => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Instance,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::ProcessCpu)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::NumaNodes => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::NumaNodes)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::Cdc => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::Cdc)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::ChangeFeed => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::WaitCounters => DatasetFacts {
            streams: &[TelemetryStream::WaitCounterSamples],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::RefusedForPool,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::Waits),
        },
        MssqlDataset::PlanCacheSummary => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::PlanCacheSummary),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::PlanCache),
        },
        MssqlDataset::Tuning => DatasetFacts {
            streams: &[TelemetryStream::TuningObservations],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::Tuning),
        },
        MssqlDataset::CachedDefinitions => DatasetFacts {
            streams: &[TelemetryStream::ObjectDefinitions],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
        },
        MssqlDataset::CachedRuntime => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: Some(LocalResourceRead::Measurement),
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::Spills),
        },
    }
}
