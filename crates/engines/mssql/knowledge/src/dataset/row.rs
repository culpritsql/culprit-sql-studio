//! One row per dataset, for what the collection path and the checks have to know about it.
use super::{DatabaseAnalysis, LocalResourceRead, MssqlDataset, UnscopedRead};
use crate::reads::{datasets_of_reads, facts_of};
use crate::resources::processor_capture::ProcessorRead;
use culprit_model::{SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{TelemetryStream, recipes::RecipeSubject, saved_scan::ScanUse};

/// Every column is required, so a new dataset answers each question before it compiles.
pub struct DatasetFacts {
    /// The first stream carries the counted rows.
    pub streams: &'static [TelemetryStream],
    /// Whom a request may name that says no more than the dataset.
    pub plain_subject: PlainSubject,
    /// Whether a capture is complete that recorded no request, no question and no scope.
    pub complete_without_scope: bool,
    /// What such a capture has to prove instead.
    pub unscoped: Unscoped,
    /// Which process may answer for a database, so that the capture names both.
    pub answered_by: Option<LocalResourceRead>,
    /// What the checks do with a capture of it.
    pub read_by: ScanUse<DatabaseAnalysis>,
}

impl DatasetFacts {
    /// The facts of a read whose rows say everything themselves, so its capture records no scope.
    pub(crate) fn of_plain_rows(
        subjects: &[RecipeSubject],
        answered_by: Option<LocalResourceRead>,
        read_by: ScanUse<DatabaseAnalysis>,
    ) -> Self {
        Self {
            streams: SAMPLES,
            plain_subject: PlainSubject::among(subjects),
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            answered_by,
            read_by,
        }
    }
}

pub enum PlainSubject {
    Any,
    Database,
    Instance,
    Nobody,
}

impl PlainSubject {
    fn among(subjects: &[RecipeSubject]) -> Self {
        match subjects {
            [RecipeSubject::Database] => Self::Database,
            [RecipeSubject::Shared(SharedResourceKind::Instance)] => Self::Instance,
            _ => Self::Any,
        }
    }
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
    facts_of(dataset).unwrap_or_else(|| written_here(dataset))
}

/// The datasets whose reads have no row in the table yet.
fn written_here(dataset: MssqlDataset) -> DatasetFacts {
    match dataset {
        datasets_of_reads!() => unreachable!("the read has them"),
        MssqlDataset::CompilerAdmission | MssqlDataset::WorkerStarvation | MssqlDataset::CurrentExecutionProfile => {
            DatasetFacts {
                streams: SAMPLES,
                plain_subject: PlainSubject::Any,
                complete_without_scope: true,
                unscoped: Unscoped::NeedsInput,
                answered_by: None,
                read_by: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            }
        }
        MssqlDataset::ColumnstoreRowgroups | MssqlDataset::TableMemory | MssqlDataset::FullTextPopulations => {
            DatasetFacts {
                streams: SAMPLES,
                plain_subject: PlainSubject::Nobody,
                complete_without_scope: true,
                unscoped: Unscoped::NeedsInput,
                answered_by: None,
                read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
            }
        }
        MssqlDataset::BlockingStatements
        | MssqlDataset::CacheEntryMemory
        | MssqlDataset::PageWaitWriters
        | MssqlDataset::PageTaskHolders => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Nobody,
            complete_without_scope: false,
            unscoped: Unscoped::NeedsInput,
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::PageWaitTargets => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: false,
            unscoped: Unscoped::NeedsInput,
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::CurrentRequestMemory => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::TaskSpace => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
            answered_by: Some(LocalResourceRead::Measurement),
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Incidents),
        },
        MssqlDataset::QueryCompilation => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            answered_by: None,
            // It counts finished compilations. How many requests wait to compile is in the activity captures, and
            // those open an incident for it.
            read_by: ScanUse::Read(DatabaseAnalysis::Compilations),
        },
        MssqlDataset::HyperscaleLogComponents => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Database,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::DatabasePerformanceCounters => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::SuspectPages => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Refused),
            answered_by: None,
            read_by: ScanUse::Read(DatabaseAnalysis::DamagedPages),
        },
        MssqlDataset::ProcessCpu => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Instance,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::ProcessCpu)),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::NumaNodes => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::NumaNodes)),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::Cdc => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::Cdc)),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::ChangeFeed => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed)),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
        },
        MssqlDataset::WaitCounters => DatasetFacts {
            streams: &[TelemetryStream::WaitCounterSamples],
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::RefusedForPool,
            answered_by: None,
            read_by: ScanUse::Read(DatabaseAnalysis::Waits),
        },
        MssqlDataset::PlanCacheSummary => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::PlanCacheSummary),
            answered_by: None,
            read_by: ScanUse::Read(DatabaseAnalysis::PlanCache),
        },
        MssqlDataset::Tuning => DatasetFacts {
            streams: &[TelemetryStream::TuningObservations],
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            answered_by: None,
            read_by: ScanUse::Read(DatabaseAnalysis::Tuning),
        },
        MssqlDataset::CachedDefinitions => DatasetFacts {
            streams: &[TelemetryStream::ObjectDefinitions],
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            answered_by: None,
            read_by: ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
        },
        MssqlDataset::CachedRuntime => DatasetFacts {
            streams: SAMPLES,
            plain_subject: PlainSubject::Any,
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::Standard),
            answered_by: Some(LocalResourceRead::Measurement),
            read_by: ScanUse::Read(DatabaseAnalysis::Spills),
        },
    }
}
