//! Performance Schema metadata tickets are observations, without a native pending-blocker queue.
use crate::source_question::MysqlMetadataLockFocus;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::activity::{
    ActivityBlockingFocusResult, ActivityFocusSource, ActivityLock, RequestPoint, RequestSession,
};
use culprit_protocol::{ActivitySnapshotDescription, source_observation::PublishedReadKeys};
use std::collections::BTreeSet;

use crate::{
    invalid,
    reads::{Flavor, NativeEvidenceRow},
};
use culprit_model::{ActivityKey, NativeIdentity, ObservationBounds, Result, time::canonical_time};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) mod conflicts;
mod own_lock;
pub mod queue;
mod ticket_read;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlMetadataLockResource {
    pub object_type: String,
    pub schema: String,
    pub name: String,
}
impl MysqlMetadataLockResource {
    pub fn is_valid(&self) -> bool {
        self.object_type == "TABLE" && label(&self.schema) && label(&self.name)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlMetadataTransactionEvent {
    /// Performance Schema event ID and TIMER_START; TRX_ID is documented unused in both flavors.
    pub event_id: Option<String>,
    pub timer_start: Option<String>,
    pub state: Option<String>,
    pub end_event_id: Option<String>,
}
impl MysqlMetadataTransactionEvent {
    pub fn is_valid(&self) -> bool {
        self.event_id.as_deref().is_none_or(|id| unsigned(id, true))
            && self.timer_start.as_deref().is_none_or(|start| unsigned(start, false))
            && self.state.as_deref().is_none_or(|state| matches!(state, "ACTIVE" | "COMMITTED" | "ROLLED BACK"))
            && self.end_event_id.as_deref().is_none_or(|id| unsigned(id, false))
    }
    pub fn is_active(&self) -> bool {
        self.is_valid()
            && self.state.as_deref() == Some("ACTIVE")
            && self.end_event_id.is_none()
            && self.event_id.is_some()
            && self.timer_start.is_some()
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlMetadataLockTicket {
    /// Address of the native MDL ticket, not the shared object or a durable incarnation.
    pub address: String,
    pub resource: MysqlMetadataLockResource,
    pub mode: String,
    pub duration: String,
    pub status: String,
    pub owner_thread_id: Option<String>,
    pub owner_process_id: Option<String>,
    /// Requesting native event counter; equality with a statement EVENT_ID is not assumed.
    pub owner_event_id: Option<String>,
    pub actor: Option<ActivityKey>,
    pub transaction: Option<MysqlMetadataTransactionEvent>,
    pub matched: bool,
    pub settled: bool,
}
impl MysqlMetadataLockTicket {
    pub fn is_valid(&self) -> bool {
        unsigned(&self.address, true)
            && self.resource.is_valid()
            && native_word(&self.mode)
            && native_word(&self.duration)
            && native_word(&self.status)
            && self.owner_thread_id.as_deref().is_none_or(|id| unsigned(id, false))
            && self.owner_process_id.as_deref().is_none_or(|id| unsigned(id, false))
            && self.owner_event_id.as_deref().is_none_or(|id| unsigned(id, false))
            && self.actor.as_ref().is_none_or(|actor| {
                actor.is_valid()
                    && Some(actor.session.id.as_str()) == self.owner_process_id.as_deref()
                    && actor.session.id.parse::<u32>().is_ok_and(|id| id > 0 && id.to_string() == actor.session.id)
                    && Some(actor.session.generation.as_str()) == self.owner_thread_id.as_deref()
                    && actor.transaction.as_deref().is_none_or(|id| unsigned(id, true))
                    && actor
                        .request
                        .as_ref()
                        .is_none_or(|request| unsigned(&request.id, true) && unsigned(&request.generation, false))
            })
            && (!self.matched || self.actor.is_some())
            && (!self.settled || self.matched)
            && self.transaction.as_ref().is_none_or(MysqlMetadataTransactionEvent::is_valid)
    }
    pub fn is_qualified_actor(&self) -> bool {
        self.is_valid()
            && self.matched
            && self.settled
            && self.owner_event_id.as_deref().is_some_and(|id| unsigned(id, true))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlMetadataLockAvailability {
    Observed,
    Limited,
    Unavailable,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlMetadataLockOrigin {
    MysqlPerformanceSchema,
    MariadbPerformanceSchema,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlMetadataLockPoint {
    pub origin: MysqlMetadataLockOrigin,
    pub observed_at: String,
    pub settled_at: String,
    pub subject: ActivityKey,
    pub subject_matches: bool,
    pub subject_settled: bool,
    pub availability: MysqlMetadataLockAvailability,
    pub snapshot_rows: u32,
    pub snapshot_limit: u32,
    /// The selected retained prefix reached EOF; it does not prove historical/global instrumentation completeness.
    pub snapshot_complete: bool,
    pub tickets: Vec<MysqlMetadataLockTicket>,
}
impl MysqlMetadataLockPoint {
    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        &self.subject == key
            && key.is_valid()
            && key.request.is_some()
            && ObservationBounds::new(&self.observed_at, &self.settled_at).is_some()
            && self.snapshot_limit > 0
            && self.snapshot_limit < MAX_BLOCKING_PARTICIPANTS
            && self.snapshot_rows <= self.snapshot_limit + 1
            && self.tickets.len() <= self.snapshot_limit as usize
            && self.tickets.len() <= self.snapshot_rows as usize
            && (!self.snapshot_complete || self.snapshot_rows <= self.snapshot_limit)
            && self.tickets.iter().all(MysqlMetadataLockTicket::is_valid)
            && self.tickets.iter().map(|ticket| &ticket.address).collect::<BTreeSet<_>>().len() == self.tickets.len()
            && (!self.subject_settled || self.subject_matches)
    }
    pub fn accepts_actor(&self, key: &ActivityKey) -> bool {
        &self.subject == key || self.tickets.iter().any(|ticket| ticket.actor.as_ref() == Some(key))
    }
}
fn unsigned(value: &str, positive: bool) -> bool {
    value.parse::<u64>().is_ok_and(|id| (!positive || id > 0) && id.to_string() == value)
}
fn label(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 64 && !value.chars().any(char::is_control)
}
fn native_word(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
}

fn text(row: &impl NativeEvidenceRow, field: &str) -> Result<String> {
    row.native_text(field)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
}
fn integer(row: &impl NativeEvidenceRow, field: &str) -> Result<u64> {
    row.unsigned(field)?.ok_or_else(invalid)
}

pub struct TicketSnapshot {
    pub at: String,
    pub limit: u32,
    pub rows: u32,
    pub tickets: Vec<MysqlMetadataLockTicket>,
    /// Entries that say something that no server should. The others still say who has the lock.
    pub unread: u32,
}
impl TicketSnapshot {
    pub fn complete(&self) -> bool {
        self.rows <= self.limit
    }
    /// Whether somebody else than the ones it names can be in the way.
    pub fn has_unread(&self) -> bool {
        self.unread > 0
    }
    pub fn participant_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.tickets
            .iter()
            .filter_map(|ticket| ticket.owner_process_id.as_deref()?.parse::<u64>().ok())
            .filter(|id| *id > 0 && *id <= u32::MAX as u64)
    }
}
pub fn decode_tickets(rows: &[impl NativeEvidenceRow], limit: u32) -> Result<TicketSnapshot> {
    let mut at = None;
    let mut tickets = Vec::new();
    let mut seen = BTreeSet::new();
    let (mut count, mut unread) = (0, 0);
    for row in rows {
        match text(row, "kind")?.as_str() {
            "guard" => {
                let stamp = canonical_time(&text(row, "observed_at")?)?;
                if at.replace(stamp).is_some() {
                    return Err(invalid());
                }
            }
            "ticket" => {
                count += 1;
                match decode_ticket(row) {
                    Ok(ticket) if !seen.insert(ticket.address.clone()) => return Err(invalid()),
                    Ok(ticket) if count <= limit => tickets.push(ticket),
                    Ok(_) => {}
                    Err(_) => unread += 1,
                }
            }
            _ => return Err(invalid()),
        }
    }
    let is_unreadable = unread > 0 && tickets.is_empty();
    if count > limit + 1 || rows.len() != count as usize + 1 || is_unreadable {
        return Err(invalid());
    }
    Ok(TicketSnapshot { at: at.ok_or_else(invalid)?, limit, rows: count, tickets, unread })
}

fn decode_ticket(row: &impl NativeEvidenceRow) -> Result<MysqlMetadataLockTicket> {
    let optional = |name| row.unsigned(name).map(|value| value.map(|value| value.to_string()));
    let ticket = MysqlMetadataLockTicket {
        address: integer(row, "ticket_address")?.to_string(),
        resource: MysqlMetadataLockResource {
            object_type: text(row, "object_type")?,
            schema: text(row, "object_schema")?,
            name: text(row, "object_name")?,
        },
        mode: text(row, "lock_type")?,
        duration: text(row, "lock_duration")?,
        status: text(row, "lock_status")?,
        owner_thread_id: optional("owner_thread_id")?,
        owner_process_id: optional("owner_process_id")?,
        owner_event_id: optional("owner_event_id")?,
        actor: None,
        transaction: decode_transaction(row)?,
        matched: false,
        settled: false,
    };
    ticket.is_valid().then_some(ticket).ok_or_else(invalid)
}

/// The latest transaction of the session, as the server recorded it.
///
/// A session numbers its events from 1. The server gives the memory of ended sessions to new ones and sets this number back
/// to 0. Until the new one has had a transaction, the last one of the old session still stands there. MySQL 8.4 answered so
/// in a measuring run, and the source of every supported release resets the number.
fn decode_transaction(row: &impl NativeEvidenceRow) -> Result<Option<MysqlMetadataTransactionEvent>> {
    let optional = |name| row.unsigned(name).map(|value| value.map(|value| value.to_string()));
    let transaction = MysqlMetadataTransactionEvent {
        event_id: optional("transaction_event_id")?,
        timer_start: optional("transaction_timer_start")?,
        state: row.native_text("transaction_state")?,
        end_event_id: optional("transaction_end_event_id")?,
    };
    let is_recorded = transaction.event_id.is_some()
        || transaction.timer_start.is_some()
        || transaction.state.is_some()
        || transaction.end_event_id.is_some();
    let is_of_another_session = transaction.event_id.as_deref() == Some("0");
    Ok((is_recorded && !is_of_another_session).then_some(transaction))
}

fn same_ticket(left: &MysqlMetadataLockTicket, right: &MysqlMetadataLockTicket) -> bool {
    left.address == right.address
        && left.resource == right.resource
        && left.mode == right.mode
        && left.duration == right.duration
        && left.status == right.status
        && left.owner_thread_id == right.owner_thread_id
        && left.owner_event_id == right.owner_event_id
        && left.owner_process_id == right.owner_process_id
        && left.transaction == right.transaction
}
pub fn ticket_query(limit: u32) -> String {
    // A filter/LIMIT bounds selected/retained output, not all native Performance Schema manager work.
    // Both supported flavors expose this native layout. No sys TEMPTABLE or per-actor metadata scan.
    format!(
        r#"WITH roots AS (
 SELECT p.OBJECT_TYPE,CAST(p.OBJECT_SCHEMA AS BINARY) AS exact_schema,CAST(p.OBJECT_NAME AS BINARY) AS exact_name FROM performance_schema.metadata_locks p
 WHERE p.OWNER_THREAD_ID=? AND p.OBJECT_TYPE='TABLE' AND p.OBJECT_SCHEMA=CAST(? AS BINARY) AND p.LOCK_STATUS='PENDING'
), tickets AS (
 SELECT m.OBJECT_INSTANCE_BEGIN AS ticket_address,m.OBJECT_TYPE AS object_type,m.OBJECT_SCHEMA AS object_schema,
 m.OBJECT_NAME AS object_name,m.LOCK_TYPE AS lock_type,m.LOCK_DURATION AS lock_duration,m.LOCK_STATUS AS lock_status,
 m.OWNER_THREAD_ID AS owner_thread_id,m.OWNER_EVENT_ID AS owner_event_id,t.PROCESSLIST_ID AS owner_process_id,
 tx.EVENT_ID AS transaction_event_id,tx.TIMER_START AS transaction_timer_start,tx.END_EVENT_ID AS transaction_end_event_id,tx.STATE AS transaction_state
 FROM performance_schema.metadata_locks m LEFT JOIN performance_schema.threads t ON t.THREAD_ID=m.OWNER_THREAD_ID
 LEFT JOIN performance_schema.events_transactions_current tx ON tx.THREAD_ID=m.OWNER_THREAD_ID
 WHERE EXISTS(SELECT 1 FROM roots p WHERE m.OBJECT_TYPE=p.OBJECT_TYPE AND CAST(m.OBJECT_SCHEMA AS BINARY)=p.exact_schema AND CAST(m.OBJECT_NAME AS BINARY)=p.exact_name)
 ORDER BY m.OBJECT_INSTANCE_BEGIN LIMIT {lookahead}
)
SELECT 'guard' AS kind,DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at,
 NULL AS ticket_address,NULL AS object_type,NULL AS object_schema,NULL AS object_name,NULL AS lock_type,NULL AS lock_duration,NULL AS lock_status,
 NULL AS owner_thread_id,NULL AS owner_event_id,NULL AS owner_process_id,NULL AS transaction_event_id,NULL AS transaction_timer_start,NULL AS transaction_end_event_id,NULL AS transaction_state
UNION ALL SELECT 'ticket',NULL,ticket_address,object_type,object_schema,object_name,lock_type,lock_duration,lock_status,
 owner_thread_id,owner_event_id,owner_process_id,transaction_event_id,transaction_timer_start,transaction_end_event_id,transaction_state FROM tickets"#,
        lookahead = limit + 1
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LockActor<'a> {
    pub key: &'a ActivityKey,
    pub statement: Option<&'a NativeIdentity>,
    pub idle: bool,
}

pub struct LockEndpoint<'a> {
    pub tickets: &'a TicketSnapshot,
    pub actors: Vec<LockActor<'a>>,
    pub subject_matches: bool,
    pub limited: bool,
}

/// Reconcile paid endpoints without inferring an intervening lock queue or statement history.
pub fn qualify_point(
    flavor: Flavor,
    subject: &ActivityKey,
    first: LockEndpoint<'_>,
    last: LockEndpoint<'_>,
    limited: bool,
) -> Result<MysqlMetadataLockPoint> {
    let subject_matches = first.subject_matches;
    let subject_settled = subject_matches && last.subject_matches;
    let mut retained = first.tickets.tickets.clone();
    for ticket in &mut retained {
        let current = ticket.owner_process_id.as_ref().and_then(|id| {
            first.actors.iter().find(|row| {
                &row.key.session.id == id
                    && Some(row.key.session.generation.as_str()) == ticket.owner_thread_id.as_deref()
            })
        });
        if let Some(current) = current.filter(|_| subject_matches) {
            ticket.actor = Some((*current.key).clone());
            ticket.matched = true;
            ticket.settled = last.tickets.complete()
                && last.tickets.tickets.iter().any(|next| same_ticket(ticket, next))
                && last.actors.contains(current);
        }
    }
    let complete = first.tickets.complete() && last.tickets.complete() && !limited && !first.limited && !last.limited;
    let availability = if !complete {
        MysqlMetadataLockAvailability::Limited
    } else if retained.is_empty() {
        MysqlMetadataLockAvailability::Unavailable
    } else {
        MysqlMetadataLockAvailability::Observed
    };
    let point = MysqlMetadataLockPoint {
        origin: match flavor {
            Flavor::Mysql => MysqlMetadataLockOrigin::MysqlPerformanceSchema,
            Flavor::Mariadb => MysqlMetadataLockOrigin::MariadbPerformanceSchema,
        },
        observed_at: first.tickets.at.clone(),
        settled_at: last.tickets.at.clone(),
        subject: subject.clone(),
        subject_matches,
        subject_settled,
        availability,
        snapshot_rows: first.tickets.rows.max(last.tickets.rows),
        snapshot_limit: first.tickets.limit,
        snapshot_complete: complete && !first.tickets.has_unread() && !last.tickets.has_unread(),
        tickets: retained,
    };
    if !point.is_valid_for(subject) {
        return Err(invalid());
    }
    Ok(point)
}

/// The native cohort paired with the host's authenticated selected request.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MetadataLockContextDescription<Focus> {
    pub request: Focus,
    /// Exact selected native actor keys, not a wait-for graph or a complete database activity census.
    pub cohort: Vec<ActivityKey>,
}

impl<Focus> MetadataLockContextDescription<Focus> {
    pub fn validates_cohort(&self, observations: u32, subject: Option<&ActivityKey>) -> bool {
        self.cohort.len() <= MAX_BLOCKING_PARTICIPANTS as usize
            && self.cohort.len() == observations as usize
            && self.cohort.iter().all(ActivityKey::is_valid)
            && self.cohort.iter().collect::<BTreeSet<_>>().len() == self.cohort.len()
            && subject.is_none_or(|subject| self.cohort.contains(subject))
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublishedActivity<'a> {
    MetadataLockContext {
        snapshot: &'a ActivitySnapshotDescription,
        #[serde(flatten)]
        keys: PublishedReadKeys<'a>,
        binding: FocusedRequestBinding,
        membership: FocusedRequestMembership,
        request_end: BlockingRequestState,
        cohort_rows: u32,
    },
}

impl<N: RequestSession, L: ActivityLock>
    MetadataLockContextDescription<ActivityBlockingFocusResult<RequestPoint<N, L>>>
{
    pub fn is_valid_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.request.is_valid_header(snapshot)
            && self.request.focus.is_metadata_lock_focus()
            && self.validates_cohort(
                snapshot.observations,
                (self.request.membership == FocusedRequestMembership::Observed)
                    .then_some(&self.request.focus.original.key),
            )
    }
    pub fn is_valid_source(&self, source: &impl ActivityFocusSource, snapshot: &ActivitySnapshotDescription) -> bool {
        self.is_valid_header(snapshot)
            && self.request.is_valid_source(source, snapshot)
            && source.target_partition().0.engine() == crate::ID
    }
    pub fn accepts_row(&self, row: &RequestPoint<N, L>) -> bool {
        self.request.accepts_row(row) && self.cohort.contains(&row.key)
    }

    /// Selected ticket coverage is bounded to the original cohort, never its individual actor keys.
    pub fn published_context<'a>(
        &'a self,
        snapshot: &'a ActivitySnapshotDescription,
        keys: PublishedReadKeys<'a>,
    ) -> Result<impl Serialize + 'a> {
        if !self.is_valid_header(snapshot) {
            return Err(culprit_model::locate_error!(
                culprit_model::error_detail::DeliveryProblem::Integrity.error(),
                "evidence.metadata_locks.activity_header"
            ));
        }
        Ok(PublishedActivity::MetadataLockContext {
            snapshot,
            keys,
            binding: self.request.binding,
            membership: self.request.membership,
            request_end: self.request.request_end,
            cohort_rows: snapshot.observations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, NativeActivityIdentity};
    use culprit_protocol::{
        CollectionTarget,
        blocking::own_lock::{LockQuestion, LockRead, OwnLock},
    };

    /// An open transaction keeps the lock on the table's definition while its session sleeps.
    #[test]
    fn the_holder_of_a_ticket_can_be_an_idle_session_with_an_open_transaction() {
        let ticket = |transaction: Option<&str>| MysqlMetadataLockTicket {
            address: "49".into(),
            resource: MysqlMetadataLockResource {
                object_type: "TABLE".into(),
                schema: "shop".into(),
                name: "items".into(),
            },
            mode: "SHARED_READ".into(),
            duration: "TRANSACTION".into(),
            status: "GRANTED".into(),
            owner_thread_id: Some("5".into()),
            owner_process_id: Some("1".into()),
            owner_event_id: Some("7".into()),
            actor: Some(ActivityKey {
                session: NativeActivityIdentity { id: "1".into(), generation: "5".into() },
                request: None,
                transaction: transaction.map(str::to_owned),
            }),
            transaction: None,
            matched: true,
            settled: true,
        };
        assert!(ticket(None).is_qualified_actor() && ticket(Some("420")).is_qualified_actor());
        assert!(!ticket(Some("0")).is_valid() && !ticket(Some("other")).is_valid());
    }

    /// The server can leave out any part of a transaction. What it says is kept, and nothing at all is no transaction.
    #[test]
    fn one_known_part_is_enough_for_a_transaction() {
        use crate::reads::session::{Rec, Value};
        let parts = || -> [(&'static str, Value); 4] {
            [
                ("transaction_event_id", 2u64.into()),
                ("transaction_timer_start", 9_000u64.into()),
                ("transaction_state", "ACTIVE".into()),
                ("transaction_end_event_id", 8u64.into()),
            ]
        };
        let with = |known: Option<&str>| {
            let kept = |(part, value)| (part, if known == Some(part) { value } else { Value::Null });
            decode_transaction(&Rec::from_values(parts().map(kept).into())).unwrap()
        };
        assert_eq!(with(None), None);
        for (part, _) in parts() {
            assert!(with(Some(part)).is_some(), "{part}");
        }
    }

    #[test]
    fn retained_metadata_tickets_match_only_their_original_request_database_and_window() {
        let observed_at = "2026-01-03T00:00:00Z";
        let settled_at = "2026-01-03T00:00:01Z";
        let focus = ActivityKey {
            session: NativeActivityIdentity { id: "1".into(), generation: "5".into() },
            request: Some(NativeActivityIdentity { id: "7".into(), generation: "9".into() }),
            transaction: None,
        };
        let point = MysqlMetadataLockPoint {
            origin: MysqlMetadataLockOrigin::MysqlPerformanceSchema,
            observed_at: observed_at.into(),
            settled_at: settled_at.into(),
            subject: focus.clone(),
            subject_matches: true,
            subject_settled: true,
            availability: MysqlMetadataLockAvailability::Observed,
            snapshot_rows: 1,
            snapshot_limit: 1,
            snapshot_complete: true,
            tickets: vec![MysqlMetadataLockTicket {
                address: "49".into(),
                resource: MysqlMetadataLockResource {
                    object_type: "TABLE".into(),
                    schema: "shop".into(),
                    name: "items".into(),
                },
                mode: "SHARED_READ".into(),
                duration: "TRANSACTION".into(),
                status: "PENDING".into(),
                owner_thread_id: None,
                owner_process_id: None,
                owner_event_id: None,
                actor: None,
                transaction: None,
                matched: false,
                settled: false,
            }],
        };
        let target = |engine, database| DatabaseIdentity::server(engine, database, "server.test", 3306, None).into();
        let shop: CollectionTarget = target(crate::ID, "shop");
        let fits = |point: &MysqlMetadataLockPoint, target: &CollectionTarget, asked: &ActivityKey, until, question| {
            let bounds = ObservationBounds::new(observed_at, until).unwrap();
            point.fits_read(&LockRead { target, bounds, asked, statement: None, question })
        };
        let own = LockQuestion::OwnOfEngine;
        assert!(fits(&point, &shop, &focus, settled_at, own));
        let retained: MysqlMetadataLockPoint = serde_json::from_slice(&serde_json::to_vec(&point).unwrap()).unwrap();
        assert!(fits(&retained, &shop, &focus, settled_at, own));
        assert!(!fits(&retained, &shop, &focus, observed_at, own));
        assert!(!fits(&retained, &shop, &focus, settled_at, LockQuestion::WhoBlocksWhom));
        let replaced = ActivityKey { request: None, ..focus.clone() };
        assert!(!fits(&retained, &shop, &replaced, settled_at, own));
        for target in [target(crate::ID, "inventory"), target(EngineId::from_static("test-extension"), "shop")] {
            assert!(!fits(&retained, &target, &focus, settled_at, own));
        }
    }
}
