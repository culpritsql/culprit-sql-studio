//! Native page writers retain only proven plan associations at their checked target.
use super::*;
use crate::request_work::original::redact_showplan_payload;
use culprit_model::redact::public;
use culprit_model::{OriginalDigest, plan::DefinitionPayload, valid_digest};
use culprit_protocol::{DiagnosticEvidenceRef, TelemetryStream};

mod binding;
pub use binding::MssqlPageWritePlanProof;
pub use culprit_mssql_portable::plan::{MssqlPageWriteAccess, PageWriteOperation};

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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitWriterRequest {
    pub parent: DiagnosticEvidenceRef,
    pub key: ActivityKey,
    pub statement_identity: NativeIdentity,
}

impl PageWaitWriterRequest {
    /// The original waiter may itself be selected. A second participant needs a
    /// separate row in that same frame, with its own request and statement.
    pub(super) fn valid_roster(
        waiter: &DiagnosticEvidenceRef,
        origin: culprit_protocol::request_work::RequestOrigin<'_>,
        candidates: &[Self],
    ) -> bool {
        let mut keys = BTreeSet::new();
        let other_rows = candidates.iter().map(|candidate| &candidate.parent).filter(|parent| *parent != waiter);
        (1..=MAX_PAGE_WAIT_WRITER_CANDIDATES).contains(&candidates.len())
            && matches!(&waiter.native_key, culprit_protocol::NativeRecordIdentity::Activity(key) if key == origin.actor)
            && DiagnosticEvidenceRef::are_distinct(std::iter::once(waiter).chain(other_rows))
            && candidates.iter().all(|candidate| {
                candidate.parent.capture == waiter.capture
                    && matches!(&candidate.parent.native_key, culprit_protocol::NativeRecordIdentity::Activity(key) if key == &candidate.key)
                    && candidate.key.request.is_some()
                    && candidate.statement_identity.is_valid()
                    && keys.insert(&candidate.key)
                    && (&candidate.key != origin.actor
                        || candidate.parent == *waiter
                            && origin.statement_identity == Some(&candidate.statement_identity))
            })
    }
}

pub struct WriterLookup {
    pub waiter: super::capture::PageWaitLookup,
    pub address: PageWaitAddress,
    pub target: Box<MappedPageTarget>,
    pub key: String,
    pub candidates: Vec<PageWaitWriterRequest>,
}

pub type NativeWriterObservation = PageWaitWriterObservation<crate::activity::MssqlActivityPoint>;
pub type WriterWireSize = fn(&NativeWriterObservation, usize) -> Result<usize>;

pub struct WriterRead {
    pub context: NativeReadContext,
    pub observation: NativeWriterObservation,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
}

impl WriterRead {
    pub fn coverage(&self) -> culprit_model::StateSourceCoverage {
        super::capture::page_coverage(1, culprit_model::coverage::WhyPartial::OnlyAsked, None)
            .with_unread_counts(self.unread_counts.clone())
    }
}

pub use culprit_mssql_portable::reports::page_holders::PageWriterTargetState;

use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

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
            && (!matches!(
                self.relation,
                PageWriterRelation::ReadOnlyPlan | PageWriterRelation::OtherTarget | PageWriterRelation::UnnamedTarget
            ) || self.plan.is_available()
                && self.plan_identity.is_some()
                && self.request.as_ref().is_some_and(|request| request.has_statement()))
    }

    fn redact(&mut self) {
        let Self { parent, request_state, request, plan_identity, plan, relation, binding } = self;
        public((parent, request_state, plan_identity, relation, binding));
        if let Some(request) = request {
            request.redact_for_grammar(culprit_mssql_portable::PROFILE.grammar());
        }
        if let DefinitionPayload::Available { text, .. } = plan {
            *plan = redact_showplan_payload(text);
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
    use crate::activity::MssqlActivityPoint;
    use culprit_model::{
        CaptureIdentity, NativeActivityIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::{
        NativeRecordIdentity, REPRESENTATION_VERSION,
        activity::{ActivityBlockingStatus, ActivityCounters, ActivityPoint},
        batch_id,
    };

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

    fn activity_point(statement: DefinitionPayload) -> MssqlActivityPoint {
        ActivityPoint {
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms: None,
            transaction_age_ms: None,
            open_transactions: None,
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters::default()),
            session_context: None,
            key: ActivityKey {
                session: NativeActivityIdentity { id: "51".into(), generation: "2026-01-01T00:00:00Z".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "2026-01-01T00:00:01Z".into() }),
                transaction: None,
            },
            idle: false,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "running".into(),
            database: Some("shop".into()),
            command: Some("UPDATE".into()),
            elapsed_ms: Some(culprit_model::Counter::new(100)),
            waiting_on_lock: Some(false),
            wait: None,
            query_hash: None,
            statement_identity: Some(NativeIdentity::new("stmt-1")),
            code: None,
            client: None,
            statement,
            previous: None,
            statement_maintenance: None,
        }
    }

    fn candidate(
        plan: DefinitionPayload,
        request: Option<MssqlActivityPoint>,
    ) -> PageWaitWriterCandidate<MssqlActivityPoint> {
        let capture = CaptureIdentity { observation_id: "writer-test".into(), revision: None };
        let parent = DiagnosticEvidenceRef {
            origin: Default::default(),
            batch_id: batch_id(&capture.observation_id, TelemetryStream::ActivityObservations).unwrap(),
            capture,
            manifest_sha256: "a".repeat(64).into(),
            source_scope_id: "b".repeat(64),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(ActivityKey {
                session: NativeActivityIdentity { id: "51".into(), generation: "2026-01-01T00:00:00Z".into() },
                request: None,
                transaction: None,
            }),
            record_id: "c".repeat(64).into(),
            payload_sha256: "d".repeat(64).into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        };
        PageWaitWriterCandidate {
            parent,
            request_state: if request.is_some() {
                PageWaitRequestState::SameStatement
            } else {
                PageWaitRequestState::Missing
            },
            request,
            plan_identity: None,
            plan,
            relation: PageWriterRelation::Unavailable,
            binding: None,
        }
    }

    fn observation(candidates: Vec<PageWaitWriterCandidate<MssqlActivityPoint>>) -> NativeWriterObservation {
        PageWaitWriterObservation {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            focus_key: "e".repeat(64),
            target_state: PageWriterTargetState::Unavailable,
            page: None,
            candidates,
        }
    }

    /// Whoever says what a plan writes to has to have the plan, its name and the statement that it belongs to.
    #[test]
    fn a_plan_says_what_it_writes_to_only_with_its_name_and_its_statement() {
        let whole = crate::test_support::page_waits::writer().2.candidates.remove(0);
        assert!(whole.is_valid() && whole.plan.is_available() && whole.plan_identity.is_some());
        let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let told = |relation, change: fn(&mut PageWaitWriterCandidate<MssqlActivityPoint>)| {
            let mut told = PageWaitWriterCandidate { relation, binding: None, ..whole.clone() };
            change(&mut told);
            told
        };
        let without_plan = |relation| PageWaitWriterCandidate { plan: missing(), ..told(relation, |_| {}) };
        let without_statement = |relation| {
            let mut told = told(relation, |_| {});
            told.request.as_mut().unwrap().statement = missing();
            told
        };
        for relation in
            [PageWriterRelation::ReadOnlyPlan, PageWriterRelation::OtherTarget, PageWriterRelation::UnnamedTarget]
        {
            assert!(told(relation, |_| {}).is_valid(), "{relation:?}");
            assert!(
                !told(relation, |told| told.plan_identity = None).is_valid(),
                "{relation:?}, a plan without a name"
            );
            assert!(!without_plan(relation).is_valid(), "{relation:?} without a plan");
            assert!(!without_statement(relation).is_valid(), "{relation:?} without a statement");
        }
        // Whoever couldn't tell needs none of it, but a name still has to have its plan, and a write its proof.
        let unknown = PageWriterRelation::Unsupported;
        assert!(told(unknown, |told| told.plan_identity = None).is_valid());
        assert!(without_statement(unknown).is_valid());
        assert!(!without_plan(unknown).is_valid());
        assert!(!told(PageWriterRelation::TargetObjectWrite, |_| {}).is_valid());
    }

    #[test]
    fn a_plan_or_statement_that_is_too_large_says_so_itself_and_is_no_missing_row() {
        let oversized = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        let available = DefinitionPayload::sql_with_grammar("SELECT 1", culprit_mssql_portable::PROFILE.grammar());
        for writer in [
            candidate(oversized.clone(), Some(activity_point(available.clone()))),
            candidate(available, Some(activity_point(oversized))),
        ] {
            let context = NativeReadContext {
                target: culprit_model::DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: culprit_protocol::SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            };
            let read = WriterRead { context, observation: observation(vec![writer]), unread_counts: Vec::new() };
            let coverage = read.coverage();
            assert_eq!((coverage.state, coverage.stopped), (culprit_model::SourceState::Partial, None));
        }
    }
}
