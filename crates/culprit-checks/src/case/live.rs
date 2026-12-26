//! The answer about each chain that is on the screen. The same rules put it together as an incident's: only the rows come
//! from the live view, where one look is all there is and nobody keeps it.
use super::{Case, JudgedCase, who};
use crate::blocking::{SeenAt, taking_part};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, EngineId, GrammarProfile, NativeActivityIdentity, NativeIdentity, Result,
    i18n::ReportText,
    identity::valid_activity_label,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    t,
    wait_resources::MAX_IDENTIFIED_WAIT_RESOURCES,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, DiagnosticEvidenceRef, Look, NativeRecordIdentity, Session,
    SessionStatementContext,
    activity::{
        ActivityFrameEntry, ActivityIndex, ActivitySessionContext, ActivityWait, LockWait, NativeSessionDetails,
        PreviousRequest, RequestPoint, RunKey, RunningRequest,
    },
    blocking::{BlockNode, Blocking, BlockingChain, BlockingClassifier, HeadKind},
    derived_diagnosis::{
        DerivedCase,
        participants::{DerivedActor, DerivedParticipants},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};

/// The rows of a session that the server identifies only by its number.
const LIVE_SESSIONS: &str = "live-sessions";

/// What was read at once.
pub struct LiveRead<'a> {
    pub engine: &'a EngineId,
    pub grammar: &'a GrammarProfile,
    pub taken_at: &'a str,
    pub sessions: &'a [Session],
    /// Nobody who waits is missing, and nobody whom they wait for.
    pub is_complete: bool,
}

/// Says for each chain who is responsible, how sure that is, and what one look can't say. The chains are worth showing
/// without it, so a failure comes back as a sentence that stands beside them.
pub fn answer<Native, C: BlockingClassifier + ?Sized>(
    blocking: &mut Blocking<Native>,
    classifier: &C,
    read: &LiveRead<'_>,
) -> Option<ReportText> {
    let failed = answers(blocking, classifier, read).err()?;
    Some(ReportText::worded(|| t!("view.case.live.no_answer", reason = failed.message.as_str())))
}

fn answers<Native, C: BlockingClassifier + ?Sized>(
    blocking: &mut Blocking<Native>,
    classifier: &C,
    read: &LiveRead<'_>,
) -> Result<()> {
    let look = Look::live_view(read.engine, read.taken_at)?;
    for chain in &mut blocking.chains {
        chain.case = Some(Box::new(of_chain(chain, classifier, read, &look)?));
    }
    Ok(())
}

fn of_chain<Native, C: BlockingClassifier + ?Sized>(
    chain: &BlockingChain<Native>,
    classifier: &C,
    read: &LiveRead<'_>,
    look: &Look,
) -> Result<DerivedCase> {
    let nodes = nodes(&chain.tree);
    let shown = nodes.values().filter_map(|node| node.row(&nodes, classifier, read.grammar));
    let (rows, sessions): (Vec<_>, Vec<_>) = shown.unzip();
    let direct: BTreeSet<_> =
        chain.tree.children.iter().filter_map(|child| Some(&child.context.as_ref()?.id)).collect();
    let mut case = Case::default();
    if let Some(waiter) = longest_waiting(&rows, &direct) {
        let receipts = receipts(&rows, &sessions, read, look)?;
        case.merge(around(waiter, &rows, &receipts, classifier, read)?)?;
    }
    let JudgedCase { participants, verdict, .. } = case.judge(who::LOCK_HOLDER);
    Ok(DerivedCase::new(verdict, Vec::new(), participants))
}

/// The one with whom an incident about this chain would begin. Whoever waits for the head itself comes first.
fn longest_waiting<'r>(rows: &'r [Row], direct: &BTreeSet<&String>) -> Option<&'r Row> {
    let waited = |row: &Row| (direct.contains(&row.key.session.id), row.wait.as_ref().and_then(|wait| wait.elapsed_ms));
    let waits = rows.iter().filter(|row| row.wait.is_some());
    waits.max_by(|one, other| waited(one).cmp(&waited(other)).then_with(|| other.key.cmp(&one.key)))
}

fn receipts(
    rows: &[Row],
    sessions: &[&Session],
    read: &LiveRead<'_>,
    look: &Look,
) -> Result<BTreeMap<ActivityKey, DiagnosticEvidenceRef>> {
    let place = |session: &Session| {
        read.sessions.iter().position(|other| other.id == session.id && other.activity_key == session.activity_key)
    };
    let known = rows.iter().zip(sessions).filter_map(|(row, session)| Some((row, *session, place(session)?)));
    known.map(|(row, session, place)| Ok((row.key.clone(), look.row(native_key(session), place)?))).collect()
}

fn around(
    waiter: &Row,
    rows: &[Row],
    receipts: &BTreeMap<ActivityKey, DiagnosticEvidenceRef>,
    classifier: &(impl BlockingClassifier + ?Sized),
    read: &LiveRead<'_>,
) -> Result<DerivedParticipants> {
    let receipts = receipts.iter().map(|(key, receipt)| (key.clone(), receipt)).collect();
    // Within one look, a number means one session.
    let index = ActivityIndex::with_authority(rows, |_| true)?;
    let seen = SeenAt::new(&index, &receipts, read.taken_at, read.is_complete);
    let mut taken = taking_part(&seen, &waiter.key, None, classifier)?;
    for entry in &mut taken.entries {
        let Some(DerivedActor::Activity(key)) = &entry.actor else { continue };
        if key.session.generation == ONLY_IN_THIS_LOOK {
            let party = ActivityWaitOwner::Session { id: key.session.id.clone(), generation: None };
            entry.actor = Some(DerivedActor::WaitOwner(party));
        }
    }
    Ok(taken)
}

type Row = RequestPoint<NoDetails, Infallible>;

/// A live view has nothing that only one engine has.
#[derive(Clone, Debug)]
enum NoDetails {}

impl NativeSessionDetails for NoDetails {
    fn fits_engine(&self, _: &EngineId) -> bool {
        match *self {}
    }
    fn is_valid_in(&self, _: &ActivitySessionContext<Self>, _: &ActivityKey, _: bool) -> bool {
        match *self {}
    }
    fn open_transaction(&self) -> Option<&str> {
        match *self {}
    }
    fn plan_id(&self) -> Option<&str> {
        match *self {}
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        match *self {}
    }
    fn remembers_ended_work(&self) -> bool {
        match *self {}
    }

    fn reserved_memory(&self) -> Option<culprit_model::Counter> {
        match *self {}
    }

    fn transaction_log(&self) -> Option<culprit_protocol::activity::TransactionLog> {
        match *self {}
    }
    fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
        match *self {}
    }
}

/// Stands for a session that the server names only by its number. It never leaves this file.
const ONLY_IN_THIS_LOOK: &str = "only-in-this-look";

fn key(session: &Session) -> ActivityKey {
    let only_here = |id: &str| NativeActivityIdentity { id: id.into(), generation: ONLY_IN_THIS_LOOK.into() };
    session.activity_key.clone().unwrap_or_else(|| ActivityKey {
        session: only_here(&session.id),
        request: Some(only_here("0")),
        transaction: None,
    })
}

fn native_key(session: &Session) -> NativeRecordIdentity {
    match &session.activity_key {
        Some(key) => NativeRecordIdentity::Activity(key.clone()),
        None => NativeRecordIdentity::Operational { source: LIVE_SESSIONS.into(), key: session.id.clone() },
    }
}

/// One session or transaction of a chain. Somebody who waits for two of them stands in the tree twice.
struct Node<'t, Native> {
    node: &'t BlockNode<Native>,
    /// Whom it waits for, by the keys of the tree.
    waits_for: BTreeSet<&'t str>,
}

fn nodes<Native>(tree: &BlockNode<Native>) -> BTreeMap<&str, Node<'_, Native>> {
    let mut nodes = BTreeMap::new();
    let mut open = vec![(tree, None)];
    while let Some((node, blocker)) = open.pop() {
        let known = nodes.entry(node.key.as_str()).or_insert_with(|| Node { node, waits_for: BTreeSet::new() });
        // The head of a ring stands there without its lock.
        if known.node.lock.is_none() {
            known.node = node;
        }
        known.waits_for.extend(blocker);
        open.extend(node.children.iter().map(|child| (child, Some(node.key.as_str()))));
    }
    nodes
}

impl<Native> Node<'_, Native> {
    fn session(&self) -> Option<&Session> {
        self.node.context.as_ref()
    }

    /// How the ones behind it name it.
    fn party(&self) -> ActivityWaitOwner {
        match (self.session(), &self.node.owner) {
            (Some(session), _) => {
                let session = key(session).session;
                ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) }
            }
            (None, Some(owner)) => owner.clone(),
            (None, None) => ActivityWaitOwner::Session { id: self.node.session.clone(), generation: None },
        }
    }

    /// `None` if nothing is known of it but its name.
    fn row<C: BlockingClassifier + ?Sized>(
        &self,
        nodes: &BTreeMap<&str, Self>,
        classifier: &C,
        grammar: &GrammarProfile,
    ) -> Option<(Row, &Session)> {
        let session = self.session()?;
        let waits = !self.waits_for.is_empty();
        let is_idle = !waits
            && match classifier.classify_head_state(&session.state, session.transaction_ms.is_some()) {
                HeadKind::Idle | HeadKind::IdleInTransaction => true,
                HeadKind::Running | HeadKind::Waiting | HeadKind::Unknown => false,
            };
        let mut key = key(session);
        if is_idle {
            key.request = None;
        }
        let runs = key.request.is_some();
        let sql = match (&session.sql, session.sql_unavailable) {
            (Some(sql), _) => Some(DefinitionPayload::sql_with_grammar(sql, grammar)),
            (None, reason) => reason.map(|reason| DefinitionPayload::Unavailable { reason }),
        };
        let is_from_before = is_idle
            || matches!(
                session.sql_context,
                Some(SessionStatementContext::PriorSessionBatch | SessionStatementContext::PreviousStatement)
            );
        let (statement, previous) = if is_from_before { (None, sql) } else { (sql, None) };
        let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        let owners = self.waits_for.iter().filter_map(|key| nodes.get(key)).map(Self::party).collect();
        let row = Row {
            session_context: None,
            blocking_status: session.blocking_status.unwrap_or(ActivityBlockingStatus::Known),
            waiting_on_lock: session.waiting_on_lock,
            idle: is_idle,
            scope: if runs { ActivityScopeBasis::RequestDatabase } else { ActivityScopeBasis::SessionDatabase },
            state: label(&session.state)?,
            database: session.database.clone().filter(|name| !name.is_empty()),
            command: session.command.as_deref().and_then(label),
            last_request_age_ms: None,
            open_transactions: None,
            elapsed_ms: count(session.elapsed_ms),
            transaction_age_ms: count(session.transaction_ms),
            session_counters: Default::default(),
            request_counters: runs.then(Default::default),
            wait: waits.then(|| self.wait(session, owners)),
            query_hash: None,
            statement_identity: None,
            code: session.code.clone().filter(|_| runs && session.sql.is_none()).map(|mut code| {
                code.redact_for_grammar(grammar);
                code
            }),
            client: client(session),
            statement: statement.unwrap_or_else(missing),
            // If nobody asked what it ran last, there is nothing to say about that.
            previous: previous
                .filter(|text| is_idle && *text != missing())
                .map(|text| PreviousRequest::Statement { text }),
            statement_maintenance: None,
            key,
        };
        row.entry_is_valid().then_some((row, session))
    }

    fn wait(&self, session: &Session, owners: Vec<ActivityWaitOwner>) -> ActivityWait<Infallible> {
        let mut resources = session.wait_resources.clone().unwrap_or_default();
        resources.truncate(MAX_IDENTIFIED_WAIT_RESOURCES);
        let lock = self.node.lock.as_ref().map(|lock| LockWait {
            session: key(session).session.id,
            mode: lock.mode.as_deref().and_then(label),
            resource: lock.resource.as_deref().and_then(label),
            object: lock.object.clone(),
            index: lock.index.clone(),
            native: None,
        });
        ActivityWait {
            class: None,
            identified_resources: resources,
            native_type: session.wait.as_deref().and_then(label),
            elapsed_ms: count(session.wait_ms),
            owners,
            resources: lock.map(|lock| vec![lock]),
        }
    }
}

fn client(session: &Session) -> Option<ActivityClient> {
    let Session { application, user, host, .. } = session;
    let is_known = application.is_some() || user.is_some() || host.is_some();
    is_known.then(|| ActivityClient { application: application.clone(), user: user.clone(), host: host.clone() })
}

fn label(text: &str) -> Option<String> {
    valid_activity_label(text).then(|| text.to_owned())
}

/// A live view shows numbers, and only a whole one that is not negative can have been counted.
fn count(ms: Option<f64>) -> Option<Counter> {
    ms.filter(|ms| ms.is_finite() && *ms >= 0.0).map(|ms| Counter::new(ms as u64))
}

#[cfg(test)]
mod tests;
