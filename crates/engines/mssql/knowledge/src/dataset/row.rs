//! One row per dataset, for what the collection path and the checks have to know about it.
use super::{DatabaseAnalysis, IncidentFamily, LocalResourceRead, MssqlDataset, UnscopedRead};
use crate::resources::processor_capture::ProcessorRead;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{TelemetryStream, saved_scan::ScanUse};

/// Every column is required, so a new dataset answers each question before it compiles.
pub(super) struct Row {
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

pub(super) enum PlainSubject {
    Any,
    Database,
    Instance,
    Nobody,
}

pub(super) enum Unscoped {
    Always(UnscopedRead),
    /// The read answers one question, so a plain snapshot of it is refused.
    NeedsInput,
    /// A pool's counters come with the authority that proves the pool.
    RefusedForPool,
}

const SAMPLES: &[TelemetryStream] = &[TelemetryStream::OperationalSamples];

pub(super) fn row(dataset: MssqlDataset) -> Row {
    match dataset {
        MssqlDataset::CompilerAdmission | MssqlDataset::WorkerStarvation | MssqlDataset::CurrentExecutionProfile => {
            Row {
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
        MssqlDataset::ColumnstoreRowgroups | MssqlDataset::TableMemory | MssqlDataset::FullTextPopulations => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Nobody,
            plain_capture: true,
            unscoped: Unscoped::NeedsInput,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::BlockingStatements
        | MssqlDataset::CacheEntryMemory
        | MssqlDataset::PageWaitWriters
        | MssqlDataset::PageTaskHolders => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Nobody,
            plain_capture: false,
            unscoped: Unscoped::NeedsInput,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::PageWaitTargets => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: false,
            unscoped: Unscoped::NeedsInput,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::CurrentRequestMemory => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::TaskSpace => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            commit_point: false,
            local: Some(LocalResourceRead::Measurement),
            incident: Some(IncidentFamily::TaskSpace),
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::MemoryFailures => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: false,
            local: None,
            incident: Some(IncidentFamily::MemoryFailures),
            scan: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::MissingIndexes => {
            Row { scan: ScanUse::Read(DatabaseAnalysis::SuggestedIndexes), ..row(MssqlDataset::IndexOperations) }
        }
        MssqlDataset::IndexOperations => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: false,
            local: Some(LocalResourceRead::Catalog),
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::IndexCounters),
        },
        MssqlDataset::QueryCompilation => Row {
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
        MssqlDataset::HyperscaleLogComponents => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Database,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            commit_point: true,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::DatabasePerformanceCounters => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: true,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::SuspectPages => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::DamagedPages),
        },
        MssqlDataset::BackupHistory => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::LastFullBackup),
        },
        MssqlDataset::ProcessCpu => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Instance,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::ProcessCpu)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::NumaNodes => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::NumaNodes)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::Cdc => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::Cdc)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::ChangeFeed => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed)),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::WaitCounters => Row {
            streams: &[TelemetryStream::WaitCounterSamples],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::RefusedForPool,
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::Waits),
        },
        MssqlDataset::PlanCacheSummary => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::PlanCacheSummary),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::PlanCache),
        },
        MssqlDataset::Tuning => Row {
            streams: &[TelemetryStream::TuningObservations],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::Tuning),
        },
        MssqlDataset::CachedDefinitions => Row {
            streams: &[TelemetryStream::ObjectDefinitions],
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
        },
        MssqlDataset::StatementGrants => Row {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            plain_capture: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            commit_point: false,
            local: None,
            incident: None,
            scan: ScanUse::Read(DatabaseAnalysis::MemoryGrants),
        },
        MssqlDataset::CachedRuntime => Row {
            local: Some(LocalResourceRead::Measurement),
            scan: ScanUse::Read(DatabaseAnalysis::Spills),
            ..row(MssqlDataset::StatementGrants)
        },
    }
}
