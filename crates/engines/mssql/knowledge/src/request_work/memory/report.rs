//! Current execution reservations identify participants, never the statement that acquired them or a causal owner.
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::sections::memory_source_limitation;
use culprit_model::{ActivityKey, NativeIdentity, SourceOutcome, SourceState, key};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
};

use super::{
    ExecutionGrantObservation, ExecutionGrantState, RequestGrantAssociation,
    participants::{AdmissionShortfall, Participant, has_shared_admission_scope, qualified_participants},
};
use crate::request_work::participant::RequestObservation;

use culprit_model::reports::memory_participants::{
    MemoryGrantAdmission, MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantReference,
    MemoryParticipantsReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.request_memory.title"));

/// Scan and archived evidence use the same bounded reservation roster. The
/// current request does not establish which statement acquired a reservation.
pub struct RequestMemoryEvidence<'a, Request> {
    pub context: &'a NativeReadContext,
    pub observations: &'a [&'a ExecutionGrantObservation<Request>],
}

impl<N: NativeSessionDetails, L: ActivityLock> RequestMemoryEvidence<'_, RequestPoint<N, L>> {
    /// Archived headers have a declared native source independently of the
    /// acquisition's label, including unavailable and genuinely empty populations.
    pub fn explain_capture(
        self,
        source: &SourceOutcome,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<MemoryParticipantsReport> {
        if source.source.as_str() != crate::sources::CURRENT_REQUEST_MEMORY.name {
            return Err(culprit_model::locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()));
        }
        self.explain_in(Some(source), engine)
    }

    pub fn explain_in(
        self,
        source: Option<&SourceOutcome>,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<MemoryParticipantsReport> {
        engine.require_owner(self.context.target.engine())?;
        let cases = qualified_participants(self.context, self.observations, source)?;
        Ok(render_participants(self.context, self.observations, cases, source))
    }
}

fn render_participants<Request: RequestObservation>(
    context: &NativeReadContext,
    observations: &[&ExecutionGrantObservation<Request>],
    mut cases: Vec<Participant<'_, Request>>,
    source: Option<&SourceOutcome>,
) -> MemoryParticipantsReport {
    cases.sort_by(|left, right| {
        order(left.observation().state).cmp(&order(right.observation().state)).then_with(|| left.key().cmp(right.key()))
    });
    let waiting = observations.iter().filter(|row| row.state == ExecutionGrantState::Waiting).count();
    let resources = admission_resources(context, &cases, source);
    let mut limitations = limitations(context, observations, source);
    if resources.iter().any(|resource| resource.demand.is_some()) {
        limitations.push(message!("view.request_memory.demand.limit").into());
    }
    MemoryParticipantsReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: crate::request_work::participant_summary(observations.len(), waiting),
        limitations,
        entries: cases.into_iter().map(|participant| render(participant, &resources)).collect(),
        admission_resources: resources.into_iter().map(|resource| resource.admission).collect(),
    }
}

struct AdmissionResource {
    admission: MemoryGrantAdmission,
    demand: Option<ReservationDemand>,
    rebuild_reservations: RebuildReservations,
}

fn admission_resources<Request: RequestObservation>(
    context: &NativeReadContext,
    participants: &[Participant<'_, Request>],
    source: Option<&SourceOutcome>,
) -> Vec<AdmissionResource> {
    if !context.has_qualified_local_owner() {
        return vec![];
    }
    let mut resources: BTreeMap<NativeIdentity, Vec<&Participant<'_, Request>>> = BTreeMap::new();
    for participant in participants {
        if let Some(resource) = participant.resource() {
            resources.entry(resource.clone()).or_default().push(participant);
        }
    }
    resources
        .into_iter()
        .map(|(resource, members)| AdmissionResource {
            demand: ReservationDemand::from_participants(&members, source),
            rebuild_reservations: RebuildReservations::from_participants(&members),
            admission: MemoryGrantAdmission {
                resource,
                participants: members
                    .into_iter()
                    .map(|participant| MemoryParticipantReference {
                        observation_key: participant.key().to_owned(),
                        observation_identity: participant.observation().identity.clone(),
                    })
                    .collect(),
            },
        })
        .collect()
}

fn limitations<Request>(
    context: &NativeReadContext,
    observations: &[&ExecutionGrantObservation<Request>],
    source: Option<&SourceOutcome>,
) -> Vec<ReportText> {
    let mut limits = vec![
        ReportText::from(message!("view.request_memory.limit.observation")),
        ReportText::from(message!("view.request_memory.limit.ownership")),
        ReportText::from(message!("view.request_memory.limit.clock")),
        ReportText::from(message!("view.request_memory.limit.measurements")),
        ReportText::from(message!("view.request_memory.limit.population")),
    ];
    if observations.iter().any(|observation| observation.scope.is_none()) {
        limits.push(ReportText::from(message!("view.request_memory.limit.unowned")));
    }
    if observations.iter().any(|observation| observation.resource.is_none()) {
        limits.push(ReportText::from(message!("view.request_memory.limit.resource")));
    }
    if !context.has_qualified_local_owner() {
        limits.push(ReportText::from(message!("view.request_memory.limit.owner")));
    }
    if !has_shared_admission_scope(context)
        || observations.is_empty()
        || observations.iter().any(|observation| observation.resource_observation.is_none())
    {
        limits.push(ReportText::from(message!("view.request_memory.resource.unqualified")));
    }
    limits.extend(memory_source_limitation(source));
    if observations.iter().any(|observation| observation.workload_group_tempdb.is_some()) {
        limits.push(ReportText::from(message!("view.request_memory.tempdb.limit")));
    }
    limits
}

fn order(state: ExecutionGrantState) -> u8 {
    match state {
        ExecutionGrantState::Waiting => 0,
        ExecutionGrantState::Granted => 1,
    }
}

struct ParticipantWords {
    title: Message,
    explanation: Message,
    investigation: Message,
    verify: Message,
}

fn participant_words<Request>(
    participant: &Participant<'_, Request>,
    demand: Option<&ReservationDemand>,
) -> ParticipantWords {
    let observation = participant.observation();
    if let Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait) = participant.mechanism() {
        return ParticipantWords {
            title: observation.granted_kibibytes.as_ref().map_or_else(
                || message!("view.request_memory.output_wait.title"),
                |value| {
                    message!(
                        "view.request_memory.output_wait.title.amount",
                        granted = MessageValue::Digits(value.clone())
                    )
                },
            ),
            explanation: message!("view.request_memory.output_wait.explanation"),
            investigation: message!("view.request_memory.output_wait.investigation"),
            verify: message!("view.request_memory.output_wait.verify"),
        };
    }
    let (title, explanation, investigation) = match observation.state {
        ExecutionGrantState::Waiting => (
            observation.requested_kibibytes.as_ref().map_or_else(
                || message!("view.request_memory.waiting.title"),
                |value| {
                    message!(
                        "view.request_memory.waiting.title.amount",
                        requested = MessageValue::Digits(value.clone())
                    )
                },
            ),
            message!("view.request_memory.waiting.explanation"),
            message!("view.request_memory.waiting.investigation"),
        ),
        ExecutionGrantState::Granted => (
            observation.granted_kibibytes.as_ref().map_or_else(
                || message!("view.request_memory.granted.title"),
                |value| {
                    message!("view.request_memory.granted.title.amount", granted = MessageValue::Digits(value.clone()))
                },
            ),
            message!("view.request_memory.granted.explanation"),
            message!("view.request_memory.granted.investigation"),
        ),
    };
    let mut words =
        ParticipantWords { title, explanation, investigation, verify: message!("view.request_memory.verify") };
    if let Some(relation) = participant.admission_relation() {
        let detail = match relation.shortfall {
            AdmissionShortfall::RequiredAndRequested => message!(
                "view.request_memory.resource.below_required",
                available = MessageValue::Digits(relation.available.into()),
                required = MessageValue::Digits(relation.required.into()),
                requested = MessageValue::Digits(relation.requested.into())
            ),
            AdmissionShortfall::Requested => message!(
                "view.request_memory.resource.below_requested",
                available = MessageValue::Digits(relation.available.into()),
                required = MessageValue::Digits(relation.required.into()),
                requested = MessageValue::Digits(relation.requested.into())
            ),
        };
        words.explanation =
            Message::paragraph(vec![words.explanation, detail, message!("view.request_memory.resource.limit")]);
        words.investigation = message!("view.request_memory.resource.investigation");
        words.verify = message!("view.request_memory.resource.verify");
        if let Some(demand) = demand {
            words.explanation = Message::append_paragraph(demand.explanation(), words.explanation);
            words.investigation = Message::append_paragraph(demand.investigation(), words.investigation);
        }
    }
    words
}

fn render<Request: RequestObservation>(
    participant: Participant<'_, Request>,
    resources: &[AdmissionResource],
) -> MemoryParticipantExplanation {
    let observation = participant.observation();
    let admission = participant.resource().and_then(|identity| {
        resources.binary_search_by(|group| group.admission.resource.cmp(identity)).ok().map(|index| &resources[index])
    });
    let words = participant_words(&participant, admission.and_then(|resource| resource.demand.as_ref()));
    let mut words =
        with_maintenance_context(&participant, admission.map(|resource| &resource.rebuild_reservations), words);
    let mut details = vec![words.explanation, request_context(&participant)];
    if let Some(group) = explain_workload_group_tempdb(&participant) {
        details.push(group);
        words.investigation =
            Message::append_paragraph(words.investigation, message!("view.request_memory.tempdb.investigation"));
        words.verify = Message::append_paragraph(words.verify, message!("view.request_memory.tempdb.verify"));
    }
    if let Some(resource) = admission {
        let other = resource.admission.participants.len().saturating_sub(1);
        details.push(message!(
            "view.request_memory.admission.participants",
            n = other,
            count = MessageValue::Count(other as f64)
        ));
    }
    queue_details(observation, &mut details);
    for (value, metric_key) in [
        (&observation.requested_kibibytes, key!("view.request_memory.metric.requested")),
        (&observation.granted_kibibytes, key!("view.request_memory.metric.granted")),
        (&observation.used_kibibytes, key!("view.request_memory.metric.used")),
        (&observation.wait_ms, key!("view.request_memory.metric.wait")),
    ] {
        if let Some(value) = value {
            details.push(Message::catalog(metric_key, &[("n", MessageValue::Digits(value.clone()))]));
        }
    }
    MemoryParticipantExplanation {
        observation_key: participant.key().to_owned(),
        observation_identity: observation.identity.clone(),
        mechanism: participant.mechanism(),
        qualified_request: participant.qualified_request().cloned(),
        title: words.title.into(),
        explanation: Message::paragraph(details).into(),
        investigation: words.investigation.into(),
        verify: words.verify.into(),
        grant_admission: admission.map(|resource| resource.admission.resource.clone()),
    }
}

fn queue_details<Request>(observation: &ExecutionGrantObservation<Request>, details: &mut Vec<Message>) {
    if observation.state != ExecutionGrantState::Waiting {
        return;
    }
    details.push(match observation.queue.next_candidate {
        Some(true) => message!("view.request_memory.queue.next"),
        Some(false) => message!("view.request_memory.queue.not_next"),
        None => message!("view.request_memory.queue.unknown"),
    });
    if let Some(position) = &observation.queue.position {
        details.push(message!("view.request_memory.queue.position", position = MessageValue::Digits(position.clone())));
    }
    if let Some(small) = observation.queue.small {
        details.push(if small {
            message!("view.request_memory.queue.small")
        } else {
            message!("view.request_memory.queue.regular")
        });
    }
}

fn request_context<Request: RequestObservation>(participant: &Participant<'_, Request>) -> Message {
    let observation = participant.observation();
    match observation.request_association {
        RequestGrantAssociation::GenerationChecked if participant.qualified_request().is_none() => {
            message!("view.request_memory.request.unqualified")
        }
        RequestGrantAssociation::GenerationChecked => {
            if participant.current_statement().is_some() {
                message!("view.request_memory.request.observed_statement")
            } else {
                message!("view.request_memory.request.statement_unavailable")
            }
        }
        RequestGrantAssociation::MissingRequest => message!("view.request_memory.request.missing"),
        RequestGrantAssociation::ChangedRequest => message!("view.request_memory.request.changed"),
        RequestGrantAssociation::InsufficientEvidence => message!("view.request_memory.request.unqualified"),
    }
}

enum ReservationDemand {
    LargerReservation { native_count: u64, native_reserved: u64, largest: u64 },
    SeveralSmallerReservations { native_count: u64, native_reserved: u64, count: usize, smallest: u64, largest: u64 },
}

impl ReservationDemand {
    fn from_participants<Request>(
        members: &[&Participant<'_, Request>],
        source: Option<&SourceOutcome>,
    ) -> Option<Self> {
        if !matches!(source?.state, SourceState::Collected | SourceState::Partial) {
            return None;
        }
        let first = members.first()?;
        if !first.has_shared_admission_scope() {
            return None;
        }
        let native = first.observation().resource_observation.as_ref()?;
        let native_count = native.grantee_count.as_deref()?.parse::<u64>().ok()?;
        let native_reserved = native.granted_kibibytes.as_deref()?.parse::<u64>().ok()?;
        let native_waiting = native.waiter_count.as_deref()?.parse::<u64>().ok()?;
        if native_count == 0 || native_reserved == 0 || native_waiting == 0 {
            return None;
        }
        let mut requests = BTreeSet::new();
        let mut granted = Vec::new();
        let mut waiting = 0;
        let mut has_shortfall = false;
        for member in members {
            if member.observation().resource_observation.as_ref() != Some(native)
                || !requests.insert(member.qualified_request()?)
            {
                return None;
            }
            match member.observation().state {
                ExecutionGrantState::Waiting => {
                    waiting += 1;
                    has_shortfall |= member.admission_relation().is_some();
                }
                ExecutionGrantState::Granted => {
                    let amount = member.observation().positive_granted_kibibytes()?;
                    if amount > native_reserved {
                        return None;
                    }
                    granted.push(amount);
                }
            }
        }
        if !has_shortfall || native_count < granted.len() as u64 || native_waiting < waiting {
            return None;
        }
        let largest = *granted.iter().max()?;
        if u128::from(largest) * 2 > u128::from(native_reserved) {
            Some(Self::LargerReservation { native_count, native_reserved, largest })
        } else if granted.len() >= 2 {
            Some(Self::SeveralSmallerReservations {
                native_count,
                native_reserved,
                count: granted.len(),
                smallest: *granted.iter().min()?,
                largest,
            })
        } else {
            None
        }
    }

    fn explanation(&self) -> Message {
        match self {
            Self::LargerReservation { native_count, native_reserved, largest } => message!(
                "view.request_memory.demand.larger",
                native_count = MessageValue::Digits(native_count.to_string()),
                native_reserved = MessageValue::Digits(native_reserved.to_string()),
                largest = MessageValue::Digits(largest.to_string())
            ),
            Self::SeveralSmallerReservations { native_count, native_reserved, count, smallest, largest } => message!(
                "view.request_memory.demand.several",
                native_count = MessageValue::Digits(native_count.to_string()),
                native_reserved = MessageValue::Digits(native_reserved.to_string()),
                n = *count,
                count = MessageValue::Count(*count as f64),
                smallest = MessageValue::Digits(smallest.to_string()),
                largest = MessageValue::Digits(largest.to_string())
            ),
        }
    }

    fn investigation(&self) -> Message {
        match self {
            Self::LargerReservation { .. } => message!("view.request_memory.demand.larger_investigation"),
            Self::SeveralSmallerReservations { .. } => message!("view.request_memory.demand.several_investigation"),
        }
    }
}

struct RebuildReservations(Vec<ActivityKey>);

impl RebuildReservations {
    fn from_participants<Request: RequestObservation>(participants: &[&Participant<'_, Request>]) -> Self {
        Self(
            participants
                .iter()
                .filter(|participant| MaintenanceRole::of(participant) == Some(MaintenanceRole::Reserved))
                .filter_map(|participant| participant.qualified_request().cloned())
                .collect(),
        )
    }

    fn has_other_request<Request>(&self, participant: &Participant<'_, Request>) -> bool {
        participant.qualified_request().is_some_and(|request| self.0.iter().any(|reserved| reserved != request))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MaintenanceRole {
    Reserved,
    Waiting,
}

impl MaintenanceRole {
    fn of<Request: RequestObservation>(participant: &Participant<'_, Request>) -> Option<Self> {
        if !participant.has_shared_admission_scope() || participant.mechanism().is_some() {
            return None;
        }
        participant.resource()?;
        participant.current_statement()?;
        if !participant.index_rebuild() {
            return None;
        }
        match participant.observation().state {
            ExecutionGrantState::Waiting => Some(Self::Waiting),
            ExecutionGrantState::Granted if participant.observation().has_positive_reservation() => {
                Some(Self::Reserved)
            }
            ExecutionGrantState::Granted => None,
        }
    }

    fn explanation(self) -> Message {
        match self {
            Self::Reserved => message!("view.request_memory.maintenance.reserved"),
            Self::Waiting => message!("view.request_memory.maintenance.waiting"),
        }
    }
}

fn with_maintenance_context<Request: RequestObservation>(
    participant: &Participant<'_, Request>,
    reservations: Option<&RebuildReservations>,
    mut words: ParticipantWords,
) -> ParticipantWords {
    if participant.mechanism().is_some() {
        return words;
    }
    let role = MaintenanceRole::of(participant);
    let other_reservation = participant.admission_relation().is_some()
        && reservations.is_some_and(|reservations| reservations.has_other_request(participant));
    if role.is_none() && !other_reservation {
        return words;
    }
    if let Some(role) = role {
        words.explanation = Message::append_paragraph(words.explanation, role.explanation());
    }
    if other_reservation {
        words.explanation =
            Message::append_paragraph(words.explanation, message!("view.request_memory.maintenance.same_resource"));
    }
    words.investigation =
        Message::append_paragraph(words.investigation, message!("view.request_memory.maintenance.investigate"));
    words.verify = Message::append_paragraph(words.verify, message!("view.request_memory.maintenance.verify"));
    words
}

fn explain_workload_group_tempdb<Request>(participant: &Participant<'_, Request>) -> Option<Message> {
    participant.qualified_request()?;
    participant.resource()?;
    if !participant.has_shared_admission_scope() {
        return None;
    }
    let group = participant.observation().workload_group_tempdb.as_ref()?;
    let mut words =
        vec![message!("view.request_memory.tempdb.context", group = MessageValue::Digits(group.group_id.clone()))];
    words.push(group.current_kibibytes.as_ref().map_or_else(
        || message!("view.request_memory.tempdb.current_unknown"),
        |value| message!("view.request_memory.tempdb.current", value = MessageValue::Digits(value.clone())),
    ));
    if let Some(value) = &group.peak_kibibytes {
        words.push(message!("view.request_memory.tempdb.peak", value = MessageValue::Digits(value.clone())));
    }
    if let Some(count) = &group.limit_violations {
        words.push(message!("view.request_memory.tempdb.violations", count = MessageValue::Digits(count.clone())));
    }
    words.push(group.statistics_started_without_offset.as_ref().map_or_else(
        || message!("view.request_memory.tempdb.statistics_unknown"),
        |at| message!("view.request_memory.tempdb.statistics", at = MessageValue::Timestamp(at.clone())),
    ));
    match &group.stored_limits {
        None => words.push(message!("view.request_memory.tempdb.limits_unavailable")),
        Some(limits) => {
            if let Some(value) = &limits.fixed_mebibytes {
                words.push(message!("view.request_memory.tempdb.fixed", value = MessageValue::Digits(value.clone())));
            }
            if let Some(value) = &limits.percent {
                words.push(message!("view.request_memory.tempdb.percent", value = MessageValue::Digits(value.clone())));
            }
            if limits.fixed_mebibytes.is_none() && limits.percent.is_none() {
                words.push(message!("view.request_memory.tempdb.no_stored_limit"));
            }
        }
    }
    Some(Message::paragraph(words))
}

#[cfg(test)]
mod tests {
    use super::super::GrantStatementRelationship;
    use super::*;
    use crate::request_work::memory::ExecutionGrantQueue;
    use culprit_model::{DatabaseIdentity, SharedResourceIdentity, SharedResourceKind, SourceId, t};
    use culprit_protocol::SourcePartition;

    fn context() -> NativeReadContext {
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("host"),
            native: NativeIdentity::new("instance"),
        };
        NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("epoch-1".into()) },
            observed_from: "2020-01-01T08:00:00Z".into(),
            observed_until: "2020-01-01T08:02:00Z".into(),
            database_writable: Some(true),
        }
    }

    #[test]
    fn renders_waiting_before_granted_with_queue_and_source_limitations() {
        let ctx = context();
        let make = |id: &str, state: ExecutionGrantState| ExecutionGrantObservation::<
            crate::activity::MssqlActivityPoint,
        > {
            source: "current-request-memory".into(),
            identity: NativeIdentity::new(id).qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
            observed_at: "2020-01-01T08:01:00Z".into(),
            state,
            scope: None,
            resource: None,
            request: None,
            request_association: RequestGrantAssociation::MissingRequest,
            statement_relationship: GrantStatementRelationship::Unresolved,
            requested_without_offset: "2020-01-01T10:00:00.003".into(),
            granted_without_offset: (state == ExecutionGrantState::Granted).then_some("2020-01-01T10:00:00.006".into()),
            requested_kibibytes: Some("2048".into()),
            granted_kibibytes: (state == ExecutionGrantState::Granted).then_some("1024".into()),
            required_kibibytes: None,
            used_kibibytes: Some("0".into()),
            maximum_used_kibibytes: None,
            ideal_kibibytes: None,
            wait_ms: None,
            timeout_seconds: None,
            degree_of_parallelism: None,
            reserved_workers: None,
            used_workers: None,
            maximum_used_workers: None,
            workload_group: None,
            queue: ExecutionGrantQueue {
                identity: None,
                position: (state == ExecutionGrantState::Waiting).then_some("2".into()),
                next_candidate: (state == ExecutionGrantState::Waiting).then_some(true),
                small: (state == ExecutionGrantState::Waiting).then_some(false),
            },
            resource_observation: None,
            workload_group_tempdb: None,
            native_properties: Default::default(),
            available_columns: vec![],
            native_null_columns: vec![],
        };
        let granted = make("1", ExecutionGrantState::Granted);
        let waiting = make("2", ExecutionGrantState::Waiting);
        let source = SourceOutcome {
            source: SourceId::parse("current-request-memory").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let obs = [&granted, &waiting];
        let cases = qualified_participants(&ctx, &obs, Some(&source)).unwrap();
        let presentation = render_participants(&ctx, &obs, cases, Some(&source));
        assert_eq!(presentation.entries.len(), 2);
        assert_eq!(presentation.entries[0].observation_identity.id, "2");
        assert!(presentation.entries[0].explanation.contains(&t!("view.request_memory.queue.next")));
        assert!(presentation.limitations.iter().any(|text| text == &t!("view.request_memory.limit.unowned")));
    }

    #[test]
    fn qualified_participants_enforces_mssql_generation_authority_against_unestablished_and_foreign_generations() {
        use culprit_model::{
            ActivityKey, ActivityScopeBasis, MeasurementScope, NativeActivityIdentity,
            plan::{DefinitionPayload, PayloadUnavailable},
        };
        use culprit_protocol::activity::{ActivityBlockingStatus, ActivityCounters};

        let ctx = context();
        let make_obs = |generation: &str| {
            let point = crate::activity::MssqlActivityPoint {
                key: ActivityKey {
                    session: NativeActivityIdentity { id: "51".into(), generation: generation.into() },
                    request: Some(NativeActivityIdentity {
                        id: "0".into(),
                        generation: "2020-01-01T08:00:30.000".into(),
                    }),
                    transaction: None,
                },
                idle: false,
                blocking_status: ActivityBlockingStatus::Known,
                scope: ActivityScopeBasis::RequestDatabase,
                state: "running".into(),
                database: Some("shop".into()),
                command: Some("SELECT".into()),
                last_request_age_ms: None,
                open_transactions: Some(0),
                elapsed_ms: Some("100".into()),
                transaction_age_ms: None,
                session_counters: ActivityCounters::default(),
                request_counters: Some(ActivityCounters::default()),
                wait: None,
                waiting_on_lock: None,
                query_hash: None,
                statement_identity: Some(NativeIdentity::new("stmt-1")),
                client: None,
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                statement_maintenance: None,
                session_context: None,
            };
            ExecutionGrantObservation {
                source: "current-request-memory".into(),
                identity: NativeIdentity::new("1").qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
                observed_at: "2020-01-01T08:01:00Z".into(),
                state: ExecutionGrantState::Granted,
                scope: Some(MeasurementScope::Database),
                resource: None,
                request: Some(point),
                request_association: RequestGrantAssociation::GenerationChecked,
                statement_relationship: GrantStatementRelationship::Unresolved,
                requested_without_offset: "2020-01-01T10:00:00.003".into(),
                granted_without_offset: Some("2020-01-01T10:00:00.006".into()),
                requested_kibibytes: Some("2048".into()),
                granted_kibibytes: Some("1024".into()),
                required_kibibytes: None,
                used_kibibytes: Some("0".into()),
                maximum_used_kibibytes: None,
                ideal_kibibytes: None,
                wait_ms: None,
                timeout_seconds: None,
                degree_of_parallelism: None,
                reserved_workers: None,
                used_workers: None,
                maximum_used_workers: None,
                workload_group: None,
                queue: ExecutionGrantQueue { identity: None, position: None, next_candidate: None, small: None },
                resource_observation: None,
                workload_group_tempdb: None,
                native_properties: Default::default(),
                available_columns: vec![],
                native_null_columns: vec![],
            }
        };
        let source = SourceOutcome {
            source: SourceId::parse("current-request-memory").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        for rejected in ["1900-01-01T00:00:00.0000000", "2020-01-01T11:50:00.000000Z"] {
            let obs = make_obs(rejected);
            let cases = qualified_participants(&ctx, &[&obs], Some(&source)).unwrap();
            assert!(cases[0].qualified_request().is_none(), "must reject {rejected:?}");
        }
        let established = make_obs("2020-01-01T07:00:00.1533333");
        let cases = qualified_participants(&ctx, &[&established], Some(&source)).unwrap();
        assert!(cases[0].qualified_request().is_some());
    }
}
