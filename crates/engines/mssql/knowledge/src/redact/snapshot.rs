//! What a shared scan says about each native read of SQL Server.
mod requests;

use culprit_model::redact::redact_native_identity;
use culprit_model::{GrammarProfile, ResetMarker, Result, hide_secrets, ids::valid_evidence_key, message};
use culprit_protocol::redact::{FactShareDisposition, ShareRows, redact_partition, redact_read_context, redact_target};
use culprit_protocol::{CollectionStop, NativeReadContext};

use crate::facts::{MssqlFact, snapshot::OwnRow};
use crate::plan_cache::{
    grants::StatementGrantSnapshot,
    runtime::read::{CachedRuntimeRead, ScannedParts, StatementSource},
};
use crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE;
use crate::request_work::memory::RequestMemorySnapshot;
use crate::request_work::page_waits::{
    PageIndexOperationRelation, PageIndexOperations, PageReadOnce, PageWaitResolution, PageWaitSnapshot,
};
use crate::request_work::task_space::TaskSpaceSnapshot;

fn share_source(name: &mut String) {
    // An invalid label must not become a valid native observation after projection.
    if valid_evidence_key(name) {
        hide_secrets([name]);
    } else {
        name.clear();
    }
}

fn agent_jobs_disposition(valid: bool) -> FactShareDisposition {
    if valid {
        return FactShareDisposition::Keep;
    }
    FactShareDisposition::DropAndRecordUnavailable {
        order: 1,
        source: crate::agent_jobs::JOBS,
        message: message!("view.jobs.invalid"),
    }
}

pub fn cached_runtime_disposition(
    source: &mut culprit_protocol::ObservedSourceId,
    result: Result<()>,
) -> FactShareDisposition {
    match result {
        Ok(()) => {
            *source = CACHED_RUNTIME_READ_SOURCE.into();
            FactShareDisposition::Keep
        }
        Err(_) => FactShareDisposition::DropAndRecordUnavailable {
            order: 0,
            source: CACHED_RUNTIME_READ_SOURCE,
            message: message!("view.completed_spills.invalid"),
        },
    }
}

/// Use only the registered source when an invalid read has no trustworthy source label.
enum RequestRead {
    CompilerAdmission,
    QueryCompilation,
    PageWaits,
    TaskSpace,
}

impl RequestRead {
    fn disposition(self, result: Result<()>) -> FactShareDisposition {
        use crate::read_sources::{activity, query_store};
        if result.is_ok() {
            return FactShareDisposition::Keep;
        }
        let (order, source, message) = match self {
            Self::CompilerAdmission => {
                (4, query_store::COMPILATION_GATEWAYS.id, message!("view.compiler_admission.invalid"))
            }
            Self::QueryCompilation => (5, query_store::QUERY_COMPILATION.id, message!("view.compilation.invalid")),
            Self::PageWaits => (6, activity::PAGE_WAIT_TARGETS.id, message!("view.page_waits.invalid_capture")),
            Self::TaskSpace => (7, activity::TASK_SPACE.id, message!("view.task_space.invalid_capture")),
        };
        FactShareDisposition::DropAndRecordUnavailable { order, source, message }
    }
}

fn redact_compilation<Row>(
    source: &mut String,
    context: Option<&mut NativeReadContext>,
    observations: &mut [Row],
    rows: &mut impl ShareRows<Row = Row>,
    mut redact_sample: impl FnMut(&mut Row),
) {
    share_source(source);
    if let Some(context) = context {
        redact_read_context(context);
    }
    for row in observations {
        rows.observation(row);
        redact_sample(row);
    }
}

impl<Request> PageWaitSnapshot<Request> {
    fn redact_for_sharing(&mut self, mut redact_request: impl FnMut(&mut Request)) {
        share_source(&mut self.source);
        for row in &mut self.observations {
            share_source(&mut row.source);
            redact_request(&mut row.request);
            if let Some(target) = &mut row.target
                && !super::redact_page_target(target)
            {
                row.target = None;
                row.resolution = PageWaitResolution::UnverifiedSource;
                row.statement_identity = None;
                row.plan_identity = None;
                if let Some(PageIndexOperations::Observed { relation, .. }) = &mut row.index_operations {
                    *relation = PageIndexOperationRelation::UnverifiedTarget;
                }
            }
            if let Some(PageIndexOperations::Observed { object: Some(object), .. }) = &mut row.index_operations {
                redact_native_identity(object);
            }
            if let Some(owner) = row.read_once.as_mut().and_then(PageReadOnce::owner_id_mut) {
                redact_native_identity(owner);
            }
        }
    }
}

impl<Request> TaskSpaceSnapshot<Request> {
    fn redact_for_sharing(&mut self, mut redact_request: impl FnMut(&mut Request)) {
        share_source(&mut self.source);
        for row in &mut self.observations {
            share_source(&mut row.source);
            if let Some(request) = &mut row.request {
                redact_request(request);
            }
        }
    }
}

impl<Source: StatementSource> StatementGrantSnapshot<Source> {
    /// Refuses a description that no read of the cache can have, because nobody knows which names it holds.
    pub(crate) fn redact_for_sharing(&mut self, grammar: &GrammarProfile) -> Result<()> {
        let Some(ScannedParts { target, partition, .. }) = self.description.scanned_parts() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        redact_target(target);
        redact_partition(partition);
        self.capture.hide_secrets();
        self.observations.iter_mut().for_each(|row| row.statement.redact_for_grammar(grammar));
        Ok(())
    }
}

impl<Source, Row> CachedRuntimeRead<Source, Row>
where
    Source: StatementSource<Runtime = Row, Record: From<Row>>,
    Row: OwnRow,
{
    /// A read that the scan made itself. A read from a capture has a receipt, so it can't be changed.
    pub fn redact_uncaptured(&mut self, rows: &mut impl ShareRows<Row = Row>) -> Result<()> {
        if !self.is_valid() || self.is_captured() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let Some(ScannedParts { target, partition, source, sources }) = self.description.scanned_parts() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        redact_target(target);
        redact_partition(partition);
        share_source(source);
        for source in sources {
            share_source(&mut source.source);
        }
        for row in &mut self.observations {
            rows.observation(row);
            let Some(MssqlFact::MssqlCachedRuntime(runtime)) = row.lend_mut() else {
                return Err(CollectionStop::InvalidPage.error());
            };
            if let ResetMarker::Generation(generation) = &mut runtime.reset {
                hide_secrets([generation]);
            }
            // Native handles and hashes have closed hexadecimal representations.
            // Retain their equality, clocks and numerical generations.
        }
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        self.statements.values_mut().for_each(|sql| sql.redact_for_grammar(grammar));
        self.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

impl<Request> RequestMemorySnapshot<Request> {
    fn redact_for_sharing(&mut self, mut redact_request: impl FnMut(&mut Request)) {
        share_source(&mut self.source);
        redact_read_context(&mut self.context);
        for row in &mut self.observations {
            share_source(&mut row.source);
            if let Some(request) = &mut row.request {
                redact_request(request);
            }
        }
    }
}
