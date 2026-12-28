//! Extension traits for borrowing SQL Server scan, catalog, query and investigation facts from a host's records.

use crate::{
    catalog::{
        index_operations::contention::IndexContention,
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    dataset::MssqlDataset,
    facts::MssqlFact,
    query_store::compilation::CompileHistory,
    request_work::{
        compiler::focus::ActivityCompilationAdmissionFocusResult,
        memory::{ExecutionGrantObservation, focused::ActivityRequestMemoryFocusResult},
        page_waits::{
            PageWaitObservation,
            focus::{ActivityWaitFocusResult, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
        },
        task_space::TaskSpaceObservation,
    },
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::SuspectPagesRead,
};
use culprit_protocol::{
    DatasetFields, StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_rows::{Holds, Lends, LendsMut},
    source_observation::{CollectionSource, SourceObservation},
};

impl From<IndexContention> for MssqlIndexExt {
    fn from(contention: IndexContention) -> Self {
        Self { contention: Some(contention), ..Default::default() }
    }
}

pub trait MssqlKeptScanExt {
    fn mssql(&self) -> Option<&MssqlSnapshotFacts>;
    fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.mssql()?.suspect_pages.as_ref()
    }
}

impl<T: Lends<MssqlSnapshotFacts>> MssqlKeptScanExt for T {
    fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
        self.lend()
    }
}

pub trait MssqlKeptScanMutExt: MssqlKeptScanExt {
    fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts>;
}

impl<T: LendsMut<MssqlSnapshotFacts>> MssqlKeptScanMutExt for T {
    fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts> {
        self.lend_mut()
    }
}

pub trait MssqlKeptTableExt {
    fn mssql(&self) -> Option<&MssqlTableExt>;
}

impl<T: Lends<MssqlTableExt>> MssqlKeptTableExt for T {
    fn mssql(&self) -> Option<&MssqlTableExt> {
        self.lend()
    }
}

pub trait MssqlKeptTableMutExt: MssqlKeptTableExt {
    fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt>;
}

impl<T: LendsMut<MssqlTableExt>> MssqlKeptTableMutExt for T {
    fn mssql_mut(&mut self) -> Option<&mut MssqlTableExt> {
        self.lend_mut()
    }
}

pub trait MssqlKeptIndexExt {
    fn mssql(&self) -> Option<&MssqlIndexExt>;
    fn contention(&self) -> Option<&IndexContention> {
        self.mssql()?.contention.as_ref()
    }
}

impl<T: Lends<MssqlIndexExt>> MssqlKeptIndexExt for T {
    fn mssql(&self) -> Option<&MssqlIndexExt> {
        self.lend()
    }
}

pub trait MssqlKeptIndexMutExt: MssqlKeptIndexExt {
    fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt>;
    fn contention_mut(&mut self) -> Option<&mut IndexContention> {
        self.mssql_mut()?.contention.as_mut()
    }
}

impl<T: LendsMut<MssqlIndexExt>> MssqlKeptIndexMutExt for T {
    fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
        self.lend_mut()
    }
}

pub trait MssqlKeptQueryExt {
    fn compile_history(&self) -> Option<&CompileHistory>;
}

impl<T: Lends<CompileHistory>> MssqlKeptQueryExt for T {
    fn compile_history(&self) -> Option<&CompileHistory> {
        self.lend()
    }
}

pub type FocusedRequestMemoryResultRef<'a, D, N, L> =
    (&'a StateSnapshotDescription<DatasetFields<D>>, &'a ActivityRequestMemoryFocusResult<RequestPoint<N, L>>);

/// Borrowed views over SQL Server focused investigation scopes carried by a capture description.
pub trait MssqlInvestigationSourceExt<D, N, L, Source, Row> {
    fn investigation_snapshot(&self) -> Option<&MssqlFact<RequestPoint<N, L>, Source, Row>>;
    fn focused_request_memory_result(&self) -> Option<FocusedRequestMemoryResultRef<'_, D, N, L>>;
    fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult<RequestPoint<N, L>>>;
    fn page_wait_writer_focus(&self) -> Option<&PageWaitWriterFocus<RequestPoint<N, L>>>;
    fn page_task_holder_focus(&self) -> Option<&PageTaskHolderFocus<RequestPoint<N, L>>>;
    fn focused_compilation_admission(&self) -> Option<&ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>>>;
}

impl<
    T,
    D: 'static,
    Settings: 'static,
    RequestHeader: 'static,
    Blocking: 'static,
    Scope: 'static,
    Fact: 'static,
    N,
    L,
    Source: 'static,
    Row: 'static,
> MssqlInvestigationSourceExt<D, N, L, Source, Row> for T
where
    T: CollectionSource<
        Observation = SourceObservation<DatasetFields<D>, Settings, RequestHeader, Blocking, Scope, Fact>,
    >,
    D: From<MssqlDataset> + PartialEq + Copy,
    N: RequestSession,
    L: ActivityLock,
    Fact: Holds<MssqlFact<(), (), ()>, Own = MssqlFact<RequestPoint<N, L>, Source, Row>>
        + Lends<MssqlFact<RequestPoint<N, L>, Source, Row>>,
{
    fn investigation_snapshot(&self) -> Option<&MssqlFact<RequestPoint<N, L>, Source, Row>> {
        match self.observation() {
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.lend(),
            _ => None,
        }
    }

    fn focused_request_memory_result(&self) -> Option<FocusedRequestMemoryResultRef<'_, D, N, L>> {
        match self.observation() {
            SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) } => match scope.lend()? {
                MssqlFact::FocusedRequestMemoryScope { result } => Some((snapshot, result.as_ref())),
                _ => None,
            },
            _ => None,
        }
    }

    fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult<RequestPoint<N, L>>> {
        let fact = self.investigation_snapshot()?;
        let result = fact.page_wait_focus_result()?;
        fact.snapshot_scope_covers_request(self.observation().snapshot()?).then_some(result)
    }

    fn page_wait_writer_focus(&self) -> Option<&PageWaitWriterFocus<RequestPoint<N, L>>> {
        match self.investigation_snapshot()? {
            MssqlFact::PageWaitWritersScope { focus, .. } => Some(focus),
            _ => None,
        }
    }

    fn page_task_holder_focus(&self) -> Option<&PageTaskHolderFocus<RequestPoint<N, L>>> {
        match self.investigation_snapshot()? {
            MssqlFact::PageTaskHoldersScope { focus, .. } => Some(focus),
            _ => None,
        }
    }

    fn focused_compilation_admission(&self) -> Option<&ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>>> {
        match self.investigation_snapshot()? {
            MssqlFact::FocusedCompilationAdmissionScope { result } => Some(result),
            _ => None,
        }
    }
}

/// Borrowed views over SQL Server operational observation rows.
pub trait MssqlInvestigationRowExt<Request, Source, Row> {
    fn page_wait(&self) -> Option<&PageWaitObservation<Request>>;
    fn execution_grant(&self) -> Option<&ExecutionGrantObservation<Request>>;
    fn task_allocation(&self) -> Option<&TaskSpaceObservation<Request>>;
}

impl<T, Request, Source: 'static, Row: 'static> MssqlInvestigationRowExt<Request, Source, Row> for T
where
    T: Lends<MssqlFact<Request, Source, Row>>,
{
    fn page_wait(&self) -> Option<&PageWaitObservation<Request>> {
        match self.lend()? {
            MssqlFact::PageWait(page) => Some(page),
            _ => None,
        }
    }

    fn execution_grant(&self) -> Option<&ExecutionGrantObservation<Request>> {
        match self.lend()? {
            MssqlFact::ExecutionGrant(grant) => Some(grant),
            _ => None,
        }
    }

    fn task_allocation(&self) -> Option<&TaskSpaceObservation<Request>> {
        match self.lend()? {
            MssqlFact::TaskSpace(point) => Some(point),
            _ => None,
        }
    }
}
