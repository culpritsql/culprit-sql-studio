//! Project native snapshot rows through the host's shared, receipt-bound source labels.
mod requests;

use culprit_model::redact::{redact_native_qualifiers, visit_native_qualifiers};
use culprit_model::{
    ResetMarker, Result, SensitiveKind, StampLookup, StateSourceCoverage, ids::valid_evidence_key, message,
};
use culprit_protocol::redact::{
    FactShareDisposition, redact_partition, redact_read_context, redact_target, visit_partition, visit_read_context,
    visit_target,
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};

use crate::plan_cache::runtime::CachedStatementRuntime;
use crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE;
use crate::request_work::memory::RequestMemorySnapshot;
use crate::request_work::page_waits::{
    PageIndexOperationRelation, PageIndexOperations, PageWaitResolution, PageWaitSnapshot,
};
use crate::request_work::task_space::TaskSpaceSnapshot;

pub use culprit_protocol::redact::SourceLabelProjector as SourceLabels;

fn project_source(name: &mut String, labels: &mut impl SourceLabels) {
    // An invalid label must not become a valid native observation after projection.
    if valid_evidence_key(name) {
        *name = labels.name(name);
    } else {
        name.clear();
    }
}

fn agent_jobs_disposition(valid: bool) -> FactShareDisposition {
    let message =
        if valid { message!("view.mssql_agent_jobs.sharing_withheld") } else { message!("view.jobs.invalid") };
    FactShareDisposition::DropAndRecordUnavailable { order: 1, source: crate::agent_jobs::JOBS, message }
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

fn visit_compilation<Row>(
    source: &str,
    context: Option<&NativeReadContext>,
    rows: &[Row],
    visit_row: impl Fn(&Row, &mut dyn FnMut(SensitiveKind, &str)),
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit(SensitiveKind::SourceName, source);
    if let Some(context) = context {
        visit_read_context(context, visit);
    }
    for row in rows {
        visit_row(row, visit);
    }
}

fn redact_compilation<Row>(
    source: &mut String,
    context: Option<&mut NativeReadContext>,
    rows: &mut [Row],
    labels: &mut impl SourceLabels<Row = Row>,
    lookup: &StampLookup<'_>,
    mut redact_sample: impl FnMut(&mut Row),
) {
    project_source(source, labels);
    if let Some(context) = context {
        redact_read_context(context, lookup);
    }
    for row in rows {
        labels.observation(row);
        redact_sample(row);
    }
}

pub fn visit_cache<Row: crate::plan_cache::runtime::read::RuntimeSample>(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
    sources: &[StateSourceCoverage],
    rows: &[Row],
    visit_row: impl Fn(&Row, &mut dyn FnMut(SensitiveKind, &str)),
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit_target(target, visit);
    visit_partition(partition, visit);
    visit(SensitiveKind::SourceName, source);
    for source in sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in rows {
        visit_row(row, visit);
        if let Some(runtime) = row.cached_runtime()
            && let ResetMarker::Generation(generation) = &runtime.reset
        {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
}

/// A checked, uncaptured cache read. The host retains admission and receipt ownership.
pub struct CacheRead<'a, Row> {
    pub target: &'a mut CollectionTarget,
    pub partition: &'a mut SourcePartition,
    pub source: &'a mut String,
    pub sources: &'a mut [StateSourceCoverage],
    pub observations: &'a mut [Row],
}

impl<Row> CacheRead<'_, Row> {
    pub fn redact(
        self,
        labels: &mut impl SourceLabels<Row = Row>,
        lookup: &StampLookup<'_>,
        runtime: impl Fn(&mut Row) -> Option<&mut CachedStatementRuntime>,
    ) -> Result<()> {
        redact_target(self.target, lookup);
        redact_partition(self.partition, lookup);
        project_source(self.source, labels);
        for source in self.sources {
            project_source(&mut source.source, labels);
        }
        for row in self.observations {
            labels.observation(row);
            let runtime = runtime(row).ok_or_else(|| CollectionStop::InvalidPage.error())?;
            if let ResetMarker::Generation(generation) = &mut runtime.reset {
                *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
            }
            // Native handles and hashes have closed hexadecimal representations.
            // Retain their equality, clocks and numerical generations.
        }
        Ok(())
    }
}

impl<Request> PageWaitSnapshot<Request> {
    pub fn visit_sensitive(
        &self,
        visit: &mut dyn FnMut(SensitiveKind, &str),
        visit_request: impl Fn(&Request, &mut dyn FnMut(SensitiveKind, &str)),
    ) {
        visit(SensitiveKind::SourceName, &self.source);
        for row in &self.observations {
            visit(SensitiveKind::SourceName, &row.source);
            visit_request(&row.request, visit);
            if let Some(target) = &row.target {
                super::visit_page_target(target, visit);
            }
            if let Some(PageIndexOperations::Observed { object: Some(object), .. }) = &row.index_operations {
                visit_native_qualifiers(object, visit);
            }
        }
    }

    fn redact_for_sharing(
        &mut self,
        labels: &mut impl SourceLabels,
        lookup: &StampLookup<'_>,
        mut redact_request: impl FnMut(&mut Request),
    ) {
        project_source(&mut self.source, labels);
        for row in &mut self.observations {
            project_source(&mut row.source, labels);
            redact_request(&mut row.request);
            if let Some(target) = &mut row.target
                && !super::redact_page_target(target, lookup)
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
                redact_native_qualifiers(object, lookup);
            }
        }
    }
}

impl<Request> TaskSpaceSnapshot<Request> {
    pub fn visit_sensitive(
        &self,
        visit: &mut dyn FnMut(SensitiveKind, &str),
        visit_request: impl Fn(&Request, &mut dyn FnMut(SensitiveKind, &str)),
    ) {
        visit(SensitiveKind::SourceName, &self.source);
        for row in &self.observations {
            visit(SensitiveKind::SourceName, &row.source);
            if let Some(request) = &row.request {
                visit_request(request, visit);
            }
        }
    }

    fn redact_for_sharing(&mut self, labels: &mut impl SourceLabels, mut redact_request: impl FnMut(&mut Request)) {
        project_source(&mut self.source, labels);
        for row in &mut self.observations {
            project_source(&mut row.source, labels);
            if let Some(request) = &mut row.request {
                redact_request(request);
            }
        }
    }
}

pub fn redact_statement_grant_fields(
    target: &mut CollectionTarget,
    partition: &mut SourcePartition,
    capture: &mut culprit_model::CaptureIdentity,
    observations: &mut [crate::plan_cache::grants::StatementGrantStatistics],
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
    lookup: &StampLookup<'_>,
) {
    redact_target(target, lookup);
    redact_partition(partition, lookup);
    capture.observation_id = lookup.mask(SensitiveKind::ObservationId, &capture.observation_id);
    capture.revision = None;
    for row in observations {
        row.statement.redact_for_grammar(grammar);
    }
}

pub fn visit_statement_grant_fields(
    target: &CollectionTarget,
    partition: &SourcePartition,
    capture: &culprit_model::CaptureIdentity,
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit_target(target, visit);
    visit_partition(partition, visit);
    visit(SensitiveKind::ObservationId, &capture.observation_id);
}

impl<Source, Row> crate::plan_cache::runtime::read::CachedRuntimeRead<Source, Row>
where
    Source: crate::plan_cache::runtime::read::StatementSource<Runtime = Row>,
    Row: crate::plan_cache::runtime::read::RuntimeSample + Clone,
    Source::Record: From<Row>,
{
    pub fn redact_uncaptured(
        &mut self,
        labels: &mut impl SourceLabels<Row = Row>,
        lookup: &StampLookup<'_>,
        open_plain_snapshot: impl FnOnce(
            &mut Source,
        ) -> Option<(
            &mut CollectionTarget,
            &mut SourcePartition,
            &mut String,
            &mut [StateSourceCoverage],
        )>,
        runtime: impl Fn(&mut Row) -> Option<&mut CachedStatementRuntime>,
    ) -> Result<()> {
        if !self.is_valid() || self.is_captured() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let Some((target, partition, source, sources)) = open_plain_snapshot(&mut self.description) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        CacheRead { target, partition, source, sources, observations: &mut self.observations }
            .redact(labels, lookup, runtime)?;
        self.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

impl<Request> RequestMemorySnapshot<Request> {
    pub fn visit_sensitive(
        &self,
        visit: &mut dyn FnMut(SensitiveKind, &str),
        visit_request: impl Fn(&Request, &mut dyn FnMut(SensitiveKind, &str)),
    ) {
        visit(SensitiveKind::SourceName, &self.source);
        visit_read_context(&self.context, visit);
        for row in &self.observations {
            visit(SensitiveKind::SourceName, &row.source);
            if let Some(request) = &row.request {
                visit_request(request, visit);
            }
        }
    }

    fn redact_for_sharing(
        &mut self,
        labels: &mut impl SourceLabels,
        lookup: &StampLookup<'_>,
        mut redact_request: impl FnMut(&mut Request),
    ) {
        project_source(&mut self.source, labels);
        redact_read_context(&mut self.context, lookup);
        for row in &mut self.observations {
            project_source(&mut row.source, labels);
            if let Some(request) = &mut row.request {
                redact_request(request);
            }
        }
    }
}
