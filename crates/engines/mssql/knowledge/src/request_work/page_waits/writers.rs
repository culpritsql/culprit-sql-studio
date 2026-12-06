//! Native page writers retain only proven plan associations at their checked target.
use super::*;
use crate::request_work::original::redact_showplan_payload;
use culprit_model::{plan::DefinitionPayload, valid_digest};
use culprit_protocol::{DiagnosticEvidenceRef, TelemetryStream};

mod binding;
pub use binding::{MssqlPageWriteAccess, MssqlPageWritePlanProof, PageWriteOperation};

pub const WRITER_ENVELOPE_BYTES: usize = 4096;
pub const MAX_PAGE_WAIT_WRITER_CANDIDATES: usize = 8;
pub const MAX_PAGE_WAIT_WRITE_ACCESSES: usize = 64;

/// A page-wait writer capture observes one record whose database writability matches its selected waiter.
pub fn validates_scope_header(
    records: u32,
    database_writable: Option<bool>,
    participant_writable: Option<bool>,
) -> bool {
    records == 1 && database_writable.is_some() && database_writable == participant_writable
}

pub struct WriterRequest {
    pub parent: DiagnosticEvidenceRef,
    pub key: ActivityKey,
    pub statement_identity: NativeIdentity,
}

pub struct WriterLookup {
    pub waiter: super::capture::PageWaitLookup,
    pub address: PageWaitAddress,
    pub target: Box<MappedPageTarget>,
    pub key: String,
    pub candidates: Vec<WriterRequest>,
}

pub type NativeWriterObservation = PageWaitWriterObservation<crate::activity::MssqlActivityPoint>;
pub type WriterWireSize = fn(&NativeWriterObservation, usize) -> Result<usize>;

pub struct WriterRead {
    pub context: NativeReadContext,
    pub observation: NativeWriterObservation,
}

impl NativeWriterObservation {
    /// Any candidate plan or statement truncated by size limits marks the capture stopped at `ByteLimit`.
    pub fn stopped(&self) -> Option<CollectionStop> {
        use culprit_model::plan::PayloadUnavailable;
        self.candidates
            .iter()
            .any(|candidate| {
                matches!(candidate.plan, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized })
                    || candidate.request.as_ref().is_some_and(|request| {
                        matches!(
                            request.statement,
                            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
                        )
                    })
            })
            .then_some(CollectionStop::ByteLimit)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWriterTargetState {
    CurrentMapped,
    NoLongerObserved,
    ChangedTarget,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWriterRelation {
    TargetObjectWrite,
    ReadOnlyPlan,
    OtherTarget,
    Unsupported,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitWriterCandidate<Request> {
    pub parent: DiagnosticEvidenceRef,
    pub request_state: PageWaitRequestState,
    /// Fresh, guarded context for the same original request. Missing/changed requests do not acquire SQL.
    pub request: Option<Request>,
    pub plan_identity: Option<NativeIdentity>,
    /// A selected native plan, never execution of the application statement or a cached hash-only join.
    pub plan: DefinitionPayload,
    pub relation: PageWriterRelation,
    pub binding: Option<MssqlPageWritePlanProof>,
}

impl<Request: RequestObservation> PageWaitWriterCandidate<Request> {
    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::ActivityObservations
            && self.plan.is_valid()
            && self.plan_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.request.as_ref().is_none_or(RequestObservation::is_valid)
            && self.binding.as_ref().is_none_or(MssqlPageWritePlanProof::is_valid)
            && (self.request_state == PageWaitRequestState::SameStatement) == self.request.is_some()
            && (self.relation == PageWriterRelation::TargetObjectWrite) == self.binding.is_some()
            && (self.request_state == PageWaitRequestState::SameStatement
                || self.relation == PageWriterRelation::Unavailable
                    && !self.plan.is_available()
                    && self.plan_identity.is_none())
            && (self.plan.is_available() || self.plan_identity.is_none() && self.binding.is_none())
            && (self.binding.is_none() || self.plan.is_available() && self.plan_identity.is_some())
            && (!matches!(self.relation, PageWriterRelation::ReadOnlyPlan | PageWriterRelation::OtherTarget)
                || self.plan.is_available()
                    && self.plan_identity.is_some()
                    && self.request.as_ref().is_some_and(|request| request.has_statement()))
    }

    fn redact(&mut self) {
        if let Some(request) = &mut self.request {
            request.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar());
        }
        if let DefinitionPayload::Available { text, .. } = &self.plan {
            self.plan = redact_showplan_payload(text);
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitWriterObservation<Request> {
    pub observed_from: String,
    pub observed_until: String,
    pub focus_key: String,
    pub target_state: PageWriterTargetState,
    /// The newly observed waiter and mapping retain their own point, separate from the original page receipt.
    pub page: Option<Box<PageWaitObservation<Request>>>,
    /// One result for every admitted original candidate. This roster is never all writers at the resource.
    pub candidates: Vec<PageWaitWriterCandidate<Request>>,
}

impl<Request> PageWaitWriterObservation<Request> {
    pub fn map_requests<Bound>(self, mut bind: impl FnMut(Request) -> Bound) -> PageWaitWriterObservation<Bound> {
        PageWaitWriterObservation {
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            focus_key: self.focus_key,
            target_state: self.target_state,
            page: self.page.map(|page| Box::new(page.map_request(&mut bind))),
            candidates: self
                .candidates
                .into_iter()
                .map(|candidate| PageWaitWriterCandidate {
                    parent: candidate.parent,
                    request_state: candidate.request_state,
                    request: candidate.request.map(&mut bind),
                    plan_identity: candidate.plan_identity,
                    plan: candidate.plan,
                    relation: candidate.relation,
                    binding: candidate.binding,
                })
                .collect(),
        }
    }
}

impl<Request: PageWaitRequest> PageWaitWriterObservation<Request> {
    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else { return false };
        let mut parents = BTreeSet::new();
        valid_digest(&self.focus_key)
            && self.candidates.len() <= MAX_PAGE_WAIT_WRITER_CANDIDATES
            && self.page.as_ref().is_none_or(|page| {
                page.is_valid() && bounds.contains(&page.observed_from) && bounds.contains(&page.observed_until)
            })
            && (self.target_state != PageWriterTargetState::CurrentMapped
                || self.page.as_ref().is_some_and(|page| page.target.is_some()))
            && self.candidates.iter().all(|candidate| {
                candidate.is_valid()
                    && parents.insert(candidate.parent.record_id.clone())
                    && (self.target_state == PageWriterTargetState::CurrentMapped
                        || matches!(
                            candidate.relation,
                            PageWriterRelation::Unavailable | PageWriterRelation::Unsupported
                        ) && candidate.binding.is_none())
            })
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        hash(&("page-wait-writers-v1", &self.focus_key))
    }

    pub fn redact(&mut self) {
        if let Some(page) = &mut self.page {
            page.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar());
        }
        for candidate in &mut self.candidates {
            candidate.redact();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_scope_header_requires_single_record_and_matching_known_writability() {
        assert!(validates_scope_header(1, Some(true), Some(true)));
        assert!(validates_scope_header(1, Some(false), Some(false)));
        assert!(!validates_scope_header(0, Some(true), Some(true)));
        assert!(!validates_scope_header(2, Some(true), Some(true)));
        assert!(!validates_scope_header(1, None, None));
        assert!(!validates_scope_header(1, Some(true), Some(false)));
        assert!(!validates_scope_header(1, Some(true), None));
    }
}
