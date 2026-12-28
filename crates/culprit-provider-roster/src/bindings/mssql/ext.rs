//! SQL Server observations inspected by provider conformance tests.
use crate::mssql::{EngineFact, MssqlFact, telemetry::PageWaitObservation};
use culprit_core::{ObservationBody, SnapshotDraft};
use culprit_mssql::{snapshot_facts::MssqlSnapshotFacts, suspect_pages::SuspectPagesRead};

pub trait MssqlSnapshotDraftExt {
    fn mssql(&self) -> Option<&MssqlSnapshotFacts>;
    fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead>;
}

impl MssqlSnapshotDraftExt for SnapshotDraft {
    fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
        self.own()
    }

    fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.mssql()?.suspect_pages.as_ref()
    }
}

pub trait MssqlObservationBodyExt {
    fn page_wait(&self) -> Option<&PageWaitObservation>;
}

impl MssqlObservationBodyExt for ObservationBody {
    fn page_wait(&self) -> Option<&PageWaitObservation> {
        match self {
            Self::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))) => Some(page),
            _ => None,
        }
    }
}
