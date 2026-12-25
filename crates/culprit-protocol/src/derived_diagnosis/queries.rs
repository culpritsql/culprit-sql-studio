//! A saved incident binds each query and caller to native evidence. Engine-specific
//! cache identity and session metadata are supplied only by the registered host.
mod causal;
use super::validation::{valid_history_statement, valid_receipts, valid_sql_payload};
use crate::{
    ActivityWaitOwner, DiagnosticEvidenceRef, NativeRecordIdentity,
    activity::{ActivityFrameEvidence, ActivityLock, ActivitySessionContext, NativeSessionDetails, RequestPoint},
};
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::DerivedCausalRole,
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceKind},
    plan::{ActivityClient, DefinitionPayload},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A cached statement is evidence only when the native handle and offsets agree.
pub trait CachedStatementEvidence: Clone + Serialize {
    fn is_valid_statement(&self) -> bool;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedQueryIdentity<Cached> {
    Activity {
        actor: ActivityKey,
        statement: Option<NativeIdentity>,
    },
    /// Exact shared native member, not the incident database's query population. The optional database is
    /// a DB-reported display label only; it grants neither incarnation nor business ownership.
    SharedActivity {
        /// Exact original SharedResourceIdentity::telemetry_id(); an opaque locator, never native authority.
        member_id: String,
        member_kind: SharedResourceKind,
        actor: ActivityKey,
        statement: Option<NativeIdentity>,
        database: Option<String>,
    },
    QueryHistory {
        query: NativeQueryIdentity,
        plan: Option<NativePlanIdentity>,
    },
    /// An observed statement family identified by its native cumulative-counter row.
    StatementCounters(NativeQueryIdentity),
    CachedStatement(Cached),
    /// Point-native owner of a recorded wait; this is not a query identity or historical continuity.
    NativeWaitOwner(ActivityWaitOwner),
}
impl<Cached> DerivedQueryIdentity<Cached> {
    pub fn shared_scope_label(&self) -> Option<String> {
        let Self::SharedActivity { database, .. } = self else { return None };
        Some(match database {
            Some(database) => culprit_model::t!("view.synthesis.shared_database", database = database),
            None => culprit_model::t!("view.synthesis.shared_database_unknown"),
        })
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedCaller<Session> {
    pub client: Option<ActivityClient>,
    pub session_context: Option<Box<ActivitySessionContext<Session>>>,
    pub evidence: DiagnosticEvidenceRef,
}
impl<Session> DerivedCaller<Session> {
    /// An incident is read by people, and a record can hold a password in the name that a client reported.
    fn new(
        client: Option<ActivityClient>,
        session_context: Option<Box<ActivitySessionContext<Session>>>,
        evidence: DiagnosticEvidenceRef,
    ) -> Self {
        let mut caller = Self { client, session_context, evidence };
        caller.hide_secrets();
        caller
    }

    /// The client that an event or a native row names, without a session.
    pub fn from_client(client: ActivityClient, evidence: DiagnosticEvidenceRef) -> Self {
        Self::new(Some(client), None, evidence)
    }

    pub(super) fn hide_secrets(&mut self) {
        if let Some(client) = &mut self.client {
            client.hide_secrets();
        }
        if let Some(library) = self.session_context.as_mut().and_then(|session| session.client_library.as_mut()) {
            library.hide_secrets();
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedIncidentQuery<Session, Cached> {
    #[serde(deserialize_with = "required_causal_role")]
    pub causal_role: Option<DerivedCausalRole>,
    pub identity: Option<DerivedQueryIdentity<Cached>>,
    pub sql: DefinitionPayload,
    pub caller: Option<DerivedCaller<Session>>,
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

impl<N: NativeSessionDetails + Clone, L: ActivityLock, Source> ActivityFrameEvidence<'_, RequestPoint<N, L>, Source> {
    /// A frame-wide generation refusal also applies to an individually cited
    /// request. Use the same row for the identity, SQL, caller and receipt.
    pub fn incident_query<Cached>(&self, key: &ActivityKey) -> Result<Option<DerivedIncidentQuery<N, Cached>>> {
        let row = self.row(key).ok_or_else(|| DeliveryProblem::Integrity.error())?;
        if !self.has_session_generation_authority(&key.session) {
            return Ok(None);
        }
        let receipt = row.reference.ok_or_else(|| DeliveryProblem::Integrity.error())?;
        Ok(Some(DerivedIncidentQuery::from_qualified_request(row.observation, receipt.clone())))
    }
}

impl<Session: Clone> DerivedCaller<Session> {
    /// The caller can be supplied by an enclosing request observation, whose native
    /// owner has already qualified the participant and its operational receipt.
    pub fn from_qualified_request<Lock>(
        request: &RequestPoint<Session, Lock>,
        evidence: &DiagnosticEvidenceRef,
    ) -> Option<Self> {
        (request.client.is_some() || request.session_context.is_some())
            .then(|| Self::new(request.client.clone(), request.session_context.clone(), evidence.clone()))
    }
}

impl<Session: NativeSessionDetails + Clone> DerivedCaller<Session> {
    /// A direct activity receipt must name this exact actor.
    pub fn from_activity<Lock: ActivityLock>(
        observation: &RequestPoint<Session, Lock>,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<Self>> {
        if !observation.is_valid()
            || !reference.is_valid()
            || reference.native_key != NativeRecordIdentity::Activity(observation.key.clone())
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(Self::from_qualified_request(observation, reference))
    }
}

impl<Session, Cached> DerivedIncidentQuery<Session, Cached> {
    /// An event can establish a statement and a reported client. It cannot
    /// establish a live session, query identity or a causal role by itself.
    pub fn from_event(sql: DefinitionPayload, client: Option<ActivityClient>, receipt: DiagnosticEvidenceRef) -> Self {
        Self {
            causal_role: None,
            identity: None,
            sql,
            caller: client.map(|client| DerivedCaller::from_client(client, receipt.clone())),
            evidence: vec![receipt],
        }
    }
}

impl<Session: Clone, Cached> DerivedIncidentQuery<Session, Cached> {
    /// The native owner selected the participant. A captured statement or label
    /// alone grants no causal role in this incident. Without a current statement,
    /// the SQL is the whole batch, and the identity names no statement. What an idle session ran last isn't its SQL here.
    pub fn from_qualified_request<Lock>(
        request: &RequestPoint<Session, Lock>,
        reference: DiagnosticEvidenceRef,
    ) -> Self {
        Self::from_qualified_statement(request, request.current_text().clone(), reference)
    }

    pub fn from_qualified_statement<Lock>(
        request: &RequestPoint<Session, Lock>,
        sql: DefinitionPayload,
        reference: DiagnosticEvidenceRef,
    ) -> Self {
        Self {
            causal_role: None,
            identity: Some(DerivedQueryIdentity::Activity {
                actor: request.key.clone(),
                statement: request.statement_identity.clone(),
            }),
            sql,
            caller: DerivedCaller::from_qualified_request(request, &reference),
            evidence: vec![reference],
        }
    }
}

fn required_causal_role<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<Option<DerivedCausalRole>, D::Error> {
    Option::<DerivedCausalRole>::deserialize(reader)
}

impl<Session> DerivedCaller<Session> {
    pub fn is_valid(&self) -> bool {
        self.evidence.is_valid()
            && matches!(
                &self.evidence.native_key,
                NativeRecordIdentity::Activity(_) | NativeRecordIdentity::Operational { .. }
            )
            && (self.client.is_some() || self.session_context.is_some())
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
    }
}
impl<Session, Cached: CachedStatementEvidence> DerivedIncidentQuery<Session, Cached> {
    pub fn is_valid(&self) -> bool {
        !self.evidence.is_empty()
            && valid_receipts(&self.evidence)
            && valid_sql_payload(&self.sql)
            && self.valid_causal_role()
            && self.caller.as_ref().is_none_or(DerivedCaller::is_valid)
            && self.identity.as_ref().is_none_or(|identity| match identity {
                DerivedQueryIdentity::Activity { actor, statement } => {
                    actor.is_valid() && statement.as_ref().is_none_or(NativeIdentity::is_valid)
                }
                DerivedQueryIdentity::SharedActivity { member_id, member_kind, actor, statement, database } => {
                    valid_digest(member_id)
                        && matches!(member_kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                        && actor.is_valid()
                        && actor.request.is_some()
                        && statement.as_ref().is_none_or(NativeIdentity::is_valid)
                        && database.as_deref().is_none_or(|value| value.len() <= 512)
                }
                DerivedQueryIdentity::QueryHistory { query, plan } => {
                    query.is_valid()
                        && plan.as_ref().is_none_or(|plan| plan.is_valid() && plan.query == *query)
                        && self.caller.is_none()
                        && valid_history_statement(&self.sql, &self.evidence)
                }
                DerivedQueryIdentity::StatementCounters(query) => {
                    query.is_valid() && self.caller.is_none() && self.causal_role.is_none()
                        && query.statement_counter_key().is_ok_and(|key| self.evidence.iter().any(|reference|
                            matches!(&reference.native_key,NativeRecordIdentity::Operational {key: native,..} if native==&key)))
                }
                DerivedQueryIdentity::CachedStatement(context) => context.is_valid_statement(),
                DerivedQueryIdentity::NativeWaitOwner(owner) => owner.is_valid() && owner.is_blocker(),
            })
    }
    pub fn native_identity(&self) -> Option<DerivedQueryIdentity<Cached>> {
        let mut identity = self.identity.clone();
        // A shared activity's optional database is a display label. The native member owns the identity.
        if let Some(DerivedQueryIdentity::SharedActivity { database, .. }) = &mut identity {
            *database = None;
        }
        identity
    }
}
