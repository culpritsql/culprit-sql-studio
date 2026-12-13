//! Engine-independent blocking chain graph construction and rendering over classified edges.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use culprit_model::profile::blocking_codes;
use culprit_model::{Profile, format, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Session;
use crate::activity::{ActivityWaitOwner, LockWait, TransactionWaitOwner};

mod activity;
mod focus;
pub mod output;
pub mod participants;
pub mod queue;
pub use activity::from_activity;
pub use focus::FocusedRoot;

/// The authenticated owner and stream membership are established when the native frame is opened.
/// Only a settled original and complete read can support additional same-point lock conclusions.
pub struct BlockingFrame<'a, Row> {
    pub index: &'a crate::activity::ActivityIndex<'a, Row>,
    pub scope_id: &'a str,
    pub qualified: bool,
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum HeadKind {
    /// Holds a transaction open and sends nothing: the classic cause.
    IdleInTransaction,
    /// Still running a statement while holding locks.
    Running,
    /// Connected, not running anything, no transaction age known.
    Idle,
    /// Session context is hidden, repeated or lacks native owner continuity.
    Unknown,
}

/// Scope modifier for a classified lock mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockScope {
    None,
    InsertIntention,
    Gap,
    Row,
    Table,
}

impl LockScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InsertIntention => "insert_intention",
            Self::Gap => "gap",
            Self::Row => "row",
            Self::Table => "table",
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            blocking_codes::SCOPE_INSERT_INTENTION => Self::InsertIntention,
            blocking_codes::SCOPE_GAP => Self::Gap,
            blocking_codes::SCOPE_ROW => Self::Row,
            blocking_codes::SCOPE_TABLE => Self::Table,
            _ => Self::None,
        }
    }
}

/// Engine-classified lock kind rendered into plain language by the blocking analyzer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedLockKind {
    Exclusive(LockScope),
    Shared(LockScope),
    IntentExclusive(LockScope),
    IntentShared(LockScope),
    Update(LockScope),
    IntentUpdate,
    SharedAndIntent,
    SchemaStability,
    SchemaChange,
    BulkLoad,
    KeyRange,
    Row,
    TableWideExclusive,
    Any,
    Named(String),
    NamedMode(String),
}

impl ClassifiedLockKind {
    fn from_code(code: u8, scope: u8, label: Option<String>) -> Option<Self> {
        let scope = LockScope::from_code(scope);
        Some(match code {
            blocking_codes::LOCK_EXCLUSIVE => Self::Exclusive(scope),
            blocking_codes::LOCK_SHARED => Self::Shared(scope),
            blocking_codes::LOCK_INTENT_EXCLUSIVE => Self::IntentExclusive(scope),
            blocking_codes::LOCK_INTENT_SHARED => Self::IntentShared(scope),
            blocking_codes::LOCK_UPDATE => Self::Update(scope),
            blocking_codes::LOCK_INTENT_UPDATE => Self::IntentUpdate,
            blocking_codes::LOCK_SHARED_AND_INTENT => Self::SharedAndIntent,
            blocking_codes::LOCK_SCHEMA_STABILITY => Self::SchemaStability,
            blocking_codes::LOCK_SCHEMA_CHANGE => Self::SchemaChange,
            blocking_codes::LOCK_BULK_LOAD => Self::BulkLoad,
            blocking_codes::LOCK_KEY_RANGE => Self::KeyRange,
            blocking_codes::LOCK_ROW => Self::Row,
            blocking_codes::LOCK_TABLE_WIDE_EXCLUSIVE => Self::TableWideExclusive,
            blocking_codes::LOCK_ANY => Self::Any,
            blocking_codes::LOCK_NAMED => Self::Named(label?),
            blocking_codes::LOCK_NAMED_MODE => Self::NamedMode(label?),
            _ => return None,
        })
    }
}

/// Engine-supplied classification of native session states, lock waits, and prevention advice.
///
/// [`Profile`] implements this from the engine's declared blocking hooks.
/// Additional engines can supply their own implementation without editing any portable crate.
pub trait BlockingClassifier {
    fn session_wait_reports_lock_type(&self) -> bool;
    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind;
    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind>;
    fn is_lock_wait_type(&self, wait_type: &str) -> bool;
    fn is_reader_lock_wait(&self, wait_type: &str) -> bool;
    fn idle_in_transaction_prevention_advice(&self) -> String;
    fn reader_lock_advice(&self) -> Option<String>;
}

impl BlockingClassifier for Profile {
    fn session_wait_reports_lock_type(&self) -> bool {
        Profile::session_wait_reports_lock_type(self)
    }

    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind {
        use culprit_model::profile::SessionActivity;
        match self.session_activity(state, has_transaction_ms) {
            SessionActivity::IdleInTransaction => HeadKind::IdleInTransaction,
            SessionActivity::Idle => HeadKind::Idle,
            SessionActivity::Running => HeadKind::Running,
        }
    }

    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind> {
        let (code, scope, label) = self.classify_blocking_lock_code(wait_type, mode, resource)?;
        ClassifiedLockKind::from_code(code, scope, label)
    }

    fn is_lock_wait_type(&self, wait_type: &str) -> bool {
        Profile::is_lock_wait_type(self, wait_type)
    }

    fn is_reader_lock_wait(&self, wait_type: &str) -> bool {
        Profile::is_reader_lock_wait(self, wait_type)
    }

    fn idle_in_transaction_prevention_advice(&self) -> String {
        Profile::idle_in_transaction_prevention_advice(self)
    }

    fn reader_lock_advice(&self) -> Option<String> {
        self.reader_lock_rcsi_advice()
    }
}

/// One blocked session (or the head) and who waits behind it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockNode<Native> {
    /// Stable graph identity for algorithms and consumer keys. `session` is display data and is not unique across
    /// unresolved/known generations or session/transaction owner roles in one retained frame.
    pub key: String,
    pub session: String,
    /// Native session/transaction relationship when this graph comes from a typed retained Activity frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub owner: Option<ActivityWaitOwner>,
    /// The captured session context qualified for this node. Hidden, repeated or known-unqualified identities
    /// retain their topology without borrowing SQL, client details or action eligibility from an independent row.
    pub context: Option<Session>,
    /// The lock this session waits for; `None` for the head.
    pub lock: Option<LockWait<Native>>,
    /// That lock in words: "an update lock on shop.orders".
    pub waits_for: Option<String>,
    pub children: Vec<BlockNode<Native>>,
}

/// Everyone waiting, directly or through others, on one head blocker.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockingChain<Native> {
    pub head: String,
    pub head_kind: HeadKind,
    /// How long the head has been idle (idle heads) or running (running heads).
    pub head_ms: Option<f64>,
    /// Age of the head's open transaction.
    pub transaction_ms: Option<f64>,
    /// Distinct session identities waiting behind the head, directly or through others.
    pub waiters: u32,
    pub longest_wait_ms: Option<f64>,
    /// The wait most of the head's direct waiters report, e.g. `LCK_M_X` or `Lock: transactionid`.
    pub wait_type: Option<String>,
    /// The lock most of the head's direct waiters want.
    pub lock: Option<LockWait<Native>>,
    /// One sentence: who, for how long, how many wait, on what.
    pub headline: String,
    /// What this kind of head usually means and what to do, in plain language.
    pub advice: String,
    pub tree: BlockNode<Native>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Blocking<Native> {
    /// Biggest chain first.
    pub chains: Vec<BlockingChain<Native>>,
    /// Distinct session identities waiting on another session, across all chains.
    pub waiting: u32,
}

pub fn analyze_graph_in<Native: Clone, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    sessions: &[Session],
    locks: &[LockWait<Native>],
    unqualified_owner_ids: &[String],
) -> Option<Blocking<Native>> {
    let mut contexts = unique_by_session(sessions.iter().map(|row| (row.id.as_str(), row)));
    for id in unqualified_owner_ids {
        contexts.remove(id.as_str());
    }
    // A lock is independent evidence. Ambiguous resources lose only the object
    // and lock details, never the observed wait edges or a qualified session.
    let lock_of = unique_by_session(locks.iter().map(|lock| (lock.session.as_str(), lock)));
    let mut children: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for s in sessions {
        if let Some(blocker) = s.blocked_by.as_deref().filter(|b| *b != s.id) {
            children.entry(blocker).or_default().insert(&s.id);
        }
    }
    Graph { children, contexts, lock_of, owners: HashMap::new() }.render(classifier)
}

struct Graph<'a, Native> {
    children: BTreeMap<&'a str, BTreeSet<&'a str>>,
    contexts: HashMap<&'a str, &'a Session>,
    lock_of: HashMap<&'a str, &'a LockWait<Native>>,
    owners: HashMap<&'a str, &'a ActivityWaitOwner>,
}

impl<'a, Native: Clone> Graph<'a, Native> {
    fn render<C: BlockingClassifier + ?Sized>(&self, classifier: &C) -> Option<Blocking<Native>> {
        let children = &self.children;
        let has_parent = children.values().flat_map(|children| children.iter().copied()).collect::<BTreeSet<_>>();
        if children.is_empty() {
            return None;
        }

        // Heads hold locks and wait on nobody. A cycle (a deadlock being resolved right now) has no such session, so the
        // smallest id in it stands in as the head.
        let mut heads: Vec<&str> = children.keys().copied().filter(|id| !has_parent.contains(id)).collect();
        let mut placed: BTreeSet<&str> = BTreeSet::new();
        for head in &heads {
            collect(head, children, &mut placed);
        }
        for id in children.keys() {
            if !placed.contains(id) {
                heads.push(id);
                collect(id, children, &mut placed);
            }
        }

        let mut chains: Vec<BlockingChain<Native>> = heads
            .into_iter()
            .map(|head| {
                let mut seen = BTreeSet::new();
                let mut ancestors = BTreeSet::new();
                let tree = self.node(classifier, head, &mut seen, &mut ancestors);
                build_chain_in(classifier, tree)
            })
            .filter(|c| c.waiters > 0)
            .collect();
        chains.sort_by(|a, b| b.waiters.cmp(&a.waiters).then_with(|| a.tree.key.cmp(&b.tree.key)));
        let waiting = chains
            .iter()
            .flat_map(|chain| descendants(&chain.tree))
            .map(|node| node.key.as_str())
            .collect::<BTreeSet<_>>()
            .len() as u32;
        Some(Blocking { chains, waiting })
    }

    fn node<C: BlockingClassifier + ?Sized>(
        &self,
        classifier: &C,
        id: &'a str,
        seen: &mut BTreeSet<&'a str>,
        ancestors: &mut BTreeSet<&'a str>,
    ) -> BlockNode<Native> {
        let head = ancestors.is_empty();
        let children_nodes = if seen.insert(id) {
            ancestors.insert(id);
            let kids = self
                .children
                .get(id)
                .into_iter()
                .flatten()
                .filter(|c| !ancestors.contains(**c))
                .copied()
                .collect::<Vec<_>>();
            let nodes = kids.into_iter().map(|c| self.node(classifier, c, seen, ancestors)).collect();
            ancestors.remove(id);
            nodes
        } else {
            Vec::new()
        };
        let context = self.contexts.get(id).map(|session| (*session).clone());
        let lock = if head { None } else { self.lock_of.get(id).map(|l| (*l).clone()) };
        let waits_for = if head {
            None
        } else {
            let wait_type = if classifier.session_wait_reports_lock_type() {
                context.as_ref().and_then(|s| s.wait.as_deref())
            } else {
                None
            };
            lock_phrase_in(classifier, wait_type, lock.as_ref())
        };
        let owner = self.owners.get(id).copied();
        let session = match owner {
            Some(ActivityWaitOwner::Session { id, .. }) => id.as_str(),
            Some(ActivityWaitOwner::Transaction { native_id, .. } | ActivityWaitOwner::Unknown { native_id, .. }) => {
                native_id.as_str()
            }
            None => id,
        };
        BlockNode {
            key: id.to_string(),
            session: session.to_owned(),
            owner: owner.cloned(),
            context,
            lock,
            waits_for,
            children: children_nodes,
        }
    }
}

fn unique_by_session<'a, Row>(rows: impl Iterator<Item = (&'a str, &'a Row)>) -> HashMap<&'a str, &'a Row> {
    let mut unique = HashMap::new();
    for (id, row) in rows {
        unique.entry(id).and_modify(|entry| *entry = None).or_insert(Some(row));
    }
    unique.into_iter().filter_map(|(id, row)| row.map(|value| (id, value))).collect()
}

fn collect<'a>(id: &'a str, children: &BTreeMap<&'a str, BTreeSet<&'a str>>, placed: &mut BTreeSet<&'a str>) {
    if !placed.insert(id) {
        return;
    }
    for child in children.get(id).into_iter().flatten() {
        collect(child, children, placed);
    }
}

fn descendants<Native>(node: &BlockNode<Native>) -> Vec<&BlockNode<Native>> {
    let mut out = Vec::new();
    for child in &node.children {
        out.push(child);
        out.extend(descendants(child));
    }
    out
}

fn most_common<T: Ord>(items: impl Iterator<Item = T>) -> Option<T> {
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    counts.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0))).map(|(k, _)| k)
}

/// The SQL verb a session is executing ("SELECT", "UPDATE"), read from the command label or leading SQL keyword.
fn statement_verb(session: &Session) -> Option<String> {
    const VERBS: [&str; 12] = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "CREATE", "ALTER", "DROP", "TRUNCATE", "CALL",
        "WITH",
    ];
    let verb = |word: &str| {
        let upper = word.trim_start_matches('(').to_ascii_uppercase();
        VERBS.contains(&upper.as_str()).then(|| if upper == "WITH" { "SELECT".to_string() } else { upper })
    };
    session
        .command
        .as_deref()
        .and_then(|c| c.split_whitespace().next())
        .and_then(verb)
        .or_else(|| session.sql.as_deref().and_then(|t| t.split_whitespace().next()).and_then(verb))
}

fn head_kind<C: BlockingClassifier + ?Sized>(classifier: &C, session: Option<&Session>) -> HeadKind {
    session.map_or(HeadKind::Unknown, |s| classifier.classify_head_state(&s.state, s.transaction_ms.is_some()))
}

/// Render a classified lock kind in plain language.
pub fn render_lock_kind(kind: ClassifiedLockKind) -> String {
    match kind {
        ClassifiedLockKind::Exclusive(scope) => t!("core.blocking.lock.exclusive", scope = scope.as_str()),
        ClassifiedLockKind::Shared(scope) => t!("core.blocking.lock.shared", scope = scope.as_str()),
        ClassifiedLockKind::IntentExclusive(scope) => t!("core.blocking.lock.intent_exclusive", scope = scope.as_str()),
        ClassifiedLockKind::IntentShared(scope) => t!("core.blocking.lock.intent_shared", scope = scope.as_str()),
        ClassifiedLockKind::Update(scope) => t!("core.blocking.lock.update", scope = scope.as_str()),
        ClassifiedLockKind::IntentUpdate => t!("core.blocking.lock.intent_update"),
        ClassifiedLockKind::SharedAndIntent => t!("core.blocking.lock.shared_and_intent"),
        ClassifiedLockKind::SchemaStability => t!("core.blocking.lock.schema_stability"),
        ClassifiedLockKind::SchemaChange => t!("core.blocking.lock.schema_change"),
        ClassifiedLockKind::BulkLoad => t!("core.blocking.lock.bulk_load"),
        ClassifiedLockKind::KeyRange => t!("core.blocking.lock.key_range"),
        ClassifiedLockKind::Row => t!("core.blocking.lock.row"),
        ClassifiedLockKind::TableWideExclusive => t!("core.blocking.lock.table_wide_exclusive"),
        ClassifiedLockKind::Any => t!("core.blocking.lock.any"),
        ClassifiedLockKind::Named(mode) => t!("core.blocking.lock.named", mode = mode),
        ClassifiedLockKind::NamedMode(mode) => t!("core.blocking.lock.named_mode", mode = mode),
    }
}

/// Plain-language lock description classified by the owning engine.
pub fn lock_kind_in<Native, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    wait_type: Option<&str>,
    lock: Option<&LockWait<Native>>,
) -> Option<String> {
    let mode = lock.and_then(|l| l.mode.as_deref());
    let resource = lock.and_then(|l| l.resource.as_deref());
    classifier.classify_lock(wait_type, mode, resource).map(render_lock_kind)
}

/// Plain-language lock phrase combining the classified lock kind with the locked object, when known.
pub fn lock_phrase_in<Native, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    wait_type: Option<&str>,
    lock: Option<&LockWait<Native>>,
) -> Option<String> {
    let object = lock.and_then(|l| l.object.as_deref());
    match (lock_kind_in(classifier, wait_type, lock), object) {
        (Some(kind), Some(object)) => Some(t!("core.blocking.lock.on", lock = kind, object = object)),
        (Some(kind), None) => Some(kind),
        (None, Some(object)) => Some(t!("core.blocking.lock.any_on", object = object)),
        (None, None) => wait_type.map(str::to_string),
    }
}

/// Link the most common resource to its recorded waiter. The most common wait
/// is an independent aggregate and may describe another child entirely.
fn lock_witness<Native>(direct: &[BlockNode<Native>]) -> Option<&BlockNode<Native>> {
    let (object, mode, resource) = most_common(
        direct.iter().filter_map(|node| node.lock.as_ref()).map(|lock| (&lock.object, &lock.mode, &lock.resource)),
    )?;
    direct.iter().find(|node| {
        node.lock.as_ref().is_some_and(|lock| (&lock.object, &lock.mode, &lock.resource) == (object, mode, resource))
    })
}

fn build_chain_in<Native: Clone, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    tree: BlockNode<Native>,
) -> BlockingChain<Native> {
    let head = tree.session.as_str();
    let session = tree.context.as_ref();
    let kind = head_kind(classifier, session);
    let all = descendants(&tree);
    let waiters = all.iter().map(|node| node.key.as_str()).collect::<BTreeSet<_>>().len() as u32;
    let longest_wait_ms = all
        .iter()
        .filter_map(|n| n.context.as_ref().and_then(|s| s.wait_ms.or(s.elapsed_ms)))
        .fold(None, |acc: Option<f64>, v| Some(acc.map_or(v, |a| a.max(v))));
    let wait_type = if !classifier.session_wait_reports_lock_type() {
        None
    } else {
        most_common(tree.children.iter().filter_map(|n| n.context.as_ref().and_then(|s| s.wait.clone())))
    };
    let witness = lock_witness(&tree.children);
    let lock = witness.and_then(|node| node.lock.clone());
    let lock_wait = match witness {
        Some(node) if classifier.session_wait_reports_lock_type() => {
            node.context.as_ref().and_then(|session| session.wait.as_deref())
        }
        Some(_) => None,
        None => wait_type.as_deref(),
    };
    let head_ms = session.and_then(|s| s.elapsed_ms);
    let transaction_ms = session.and_then(|s| s.transaction_ms);
    let behind = match lock_phrase_in(classifier, lock_wait, lock.as_ref()) {
        Some(lock) => t!("core.blocking.behind_on", n = waiters, count = waiters.to_string(), lock = lock),
        None => t!("core.blocking.behind", n = waiters, count = waiters.to_string()),
    };
    let wait_type = wait_type.filter(|w| classifier.is_lock_wait_type(w));
    let (headline, advice) = if let Some(ActivityWaitOwner::Transaction { owner, .. }) = &tree.owner {
        let headline = if *owner == TransactionWaitOwner::Prepared {
            t!("core.blocking.headline.prepared", n = waiters, count = format::digits(waiters.to_string()))
        } else {
            t!("core.blocking.headline.transaction", n = waiters, count = format::digits(waiters.to_string()))
        };
        (headline, t!("core.blocking.advice.transaction"))
    } else {
        let headline = session_headline(kind, head, session, &behind);
        let advice = if tree.owner.is_some() && session.is_some() {
            t!("core.blocking.advice.native_session")
        } else {
            advice(classifier, kind, head, wait_type.as_deref())
        };
        (headline, advice)
    };
    BlockingChain {
        head: head.to_string(),
        head_kind: kind,
        head_ms,
        transaction_ms,
        waiters,
        longest_wait_ms,
        wait_type,
        lock,
        headline,
        advice,
        tree,
    }
}

fn session_headline(kind: HeadKind, head: &str, session: Option<&Session>, behind: &str) -> String {
    let head_ms = session.and_then(|s| s.elapsed_ms);
    match kind {
        HeadKind::IdleInTransaction => match head_ms {
            Some(ms) => t!(
                "core.blocking.headline.idle_in_transaction_for",
                head = head,
                duration = format::duration(ms),
                behind = behind
            ),
            None => t!("core.blocking.headline.idle_in_transaction", head = head, behind = behind),
        },
        HeadKind::Running => {
            let statement = match session.and_then(|s| s.maintenance) {
                Some(kind) => kind.label(),
                None => match session.and_then(statement_verb) {
                    Some(verb) => t!("core.blocking.statement_verb", verb = verb),
                    None => t!("core.blocking.statement"),
                },
            };
            match head_ms {
                Some(ms) => t!(
                    "core.blocking.headline.running_for",
                    head = head,
                    statement = statement,
                    duration = format::duration(ms),
                    behind = behind
                ),
                None => t!("core.blocking.headline.running", head = head, statement = statement, behind = behind),
            }
        }
        HeadKind::Idle => t!("core.blocking.headline.idle", head = head, behind = behind),
        HeadKind::Unknown => t!("core.blocking.headline.unknown", head = head, behind = behind),
    }
}

fn advice<C: BlockingClassifier + ?Sized>(
    classifier: &C,
    kind: HeadKind,
    head: &str,
    wait_type: Option<&str>,
) -> String {
    let readers = wait_type.is_some_and(|w| classifier.is_reader_lock_wait(w));
    match kind {
        HeadKind::IdleInTransaction => {
            let prevent = classifier.idle_in_transaction_prevention_advice();
            [t!("core.blocking.advice.idle_in_transaction", head = head), prevent].join(" ")
        }
        HeadKind::Running => {
            let mut sentences = vec![t!("core.blocking.advice.running")];
            if readers && let Some(extra) = classifier.reader_lock_advice() {
                sentences.push(extra);
            }
            sentences.join(" ")
        }
        HeadKind::Idle => t!("core.blocking.advice.idle", head = head),
        HeadKind::Unknown => t!("core.blocking.advice.unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlockingClassifier, ClassifiedLockKind, HeadKind, LockScope, analyze_graph_in, lock_kind_in, lock_phrase_in,
    };
    use crate::Session;
    use crate::activity::LockWait;

    struct SeventhEngineClassifier;

    impl BlockingClassifier for SeventhEngineClassifier {
        fn session_wait_reports_lock_type(&self) -> bool {
            true
        }

        fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind {
            match state {
                "parked" if has_transaction_ms => HeadKind::IdleInTransaction,
                "parked" => HeadKind::Idle,
                _ => HeadKind::Running,
            }
        }

        fn classify_lock(
            &self,
            wait_type: Option<&str>,
            mode: Option<&str>,
            resource: Option<&str>,
        ) -> Option<ClassifiedLockKind> {
            match (wait_type, mode, resource) {
                (Some("CUSTOM_READ_LOCK"), _, _) => Some(ClassifiedLockKind::Shared(LockScope::Row)),
                (_, Some("CUSTOM_WRITE"), Some("TABLE")) => Some(ClassifiedLockKind::Exclusive(LockScope::Table)),
                (_, Some(other), _) => Some(ClassifiedLockKind::NamedMode(other.to_string())),
                _ => None,
            }
        }

        fn is_lock_wait_type(&self, wait_type: &str) -> bool {
            wait_type.starts_with("CUSTOM_")
        }

        fn is_reader_lock_wait(&self, wait_type: &str) -> bool {
            wait_type == "CUSTOM_READ_LOCK"
        }

        fn idle_in_transaction_prevention_advice(&self) -> String {
            "Configure custom_idle_tx_timeout.".into()
        }

        fn reader_lock_advice(&self) -> Option<String> {
            Some("Enable snapshot readers on the custom engine.".into())
        }
    }

    fn session(id: &str, state: &str, blocked_by: Option<&str>, wait: Option<&str>) -> Session {
        Session {
            resource_usage: None,
            progress_eligible: None,
            sql_context: None,
            activity_key: None,
            action_target: None,
            id: id.into(),
            user: Some("app".into()),
            application: None,
            host: None,
            database: Some("shop".into()),
            state: state.into(),
            command: None,
            wait: wait.map(str::to_string),
            waiting_on_lock: Some(blocked_by.is_some()),
            wait_resources: None,
            wait_ms: blocked_by.map(|_| 5_000.0),
            blocked_by: blocked_by.map(str::to_string),
            elapsed_ms: Some(12_000.0),
            transaction_ms: Some(15_000.0),
            cpu_ms: None,
            reads: None,
            sql: None,
            maintenance: None,
        }
    }

    fn table_lock(waiter: &str, object: &str) -> LockWait<()> {
        LockWait {
            session: waiter.into(),
            mode: Some("CUSTOM_WRITE".into()),
            resource: Some("TABLE".into()),
            object: Some(object.into()),
            index: None,
            native: None,
        }
    }

    #[test]
    fn ambiguous_waiter_locks_cannot_choose_an_object_by_input_order() {
        let sessions = [session("1", "busy", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))];
        let mut locks = [table_lock("2", "shop.orders"), table_lock("2", "shop.users")];
        let expected = analyze_graph_in::<(), _>(&SeventhEngineClassifier, &sessions, &[], &[]).unwrap();
        for _ in 0..2 {
            let graph = analyze_graph_in(&SeventhEngineClassifier, &sessions, &locks, &[]).unwrap();
            assert_eq!(graph, expected);
            locks.reverse();
        }
        let one = analyze_graph_in(&SeventhEngineClassifier, &sessions, &locks[..1], &["2".into()]).unwrap();
        assert_eq!(one.chains[0].lock.as_ref(), Some(&locks[0]));
        assert!(one.chains[0].tree.children[0].context.is_none());
    }

    #[test]
    fn the_blocking_headline_pairs_an_object_only_with_its_own_waiter() {
        let sessions = [
            session("1", "busy", None, None),
            session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK")),
            session("3", "waiting", Some("1"), Some("CUSTOM_READ_LOCK")),
            session("4", "waiting", Some("1"), Some("OTHER_WAIT")),
        ];
        let graph =
            analyze_graph_in(&SeventhEngineClassifier, &sessions, &[table_lock("4", "shop.orders")], &[]).unwrap();
        let chain = &graph.chains[0];
        assert_eq!(chain.wait_type.as_deref(), Some("CUSTOM_READ_LOCK"));
        assert_eq!(chain.lock.as_ref().unwrap().session, "4");
        assert!(chain.headline.contains("an exclusive table lock on shop.orders"), "{}", chain.headline);
        assert!(chain.advice.contains("Enable snapshot readers on the custom engine."));
    }

    #[test]
    fn custom_classifier_drives_graph_and_wording_without_portable_engine_spellings() {
        let classifier = SeventhEngineClassifier;
        let lock: LockWait<()> = LockWait {
            session: "2".into(),
            mode: Some("CUSTOM_WRITE".into()),
            resource: Some("TABLE".into()),
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(lock_kind_in(&classifier, None, Some(&lock)).as_deref(), Some("an exclusive table lock"));
        assert_eq!(
            lock_phrase_in(&classifier, Some("CUSTOM_READ_LOCK"), Some(&lock)).as_deref(),
            Some("a shared row lock on shop.orders")
        );
        assert_eq!(lock_phrase_in::<(), _>(&classifier, Some("OTHER_WAIT"), None).as_deref(), Some("OTHER_WAIT"));

        let idle_graph = analyze_graph_in(
            &classifier,
            &[session("1", "parked", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))],
            std::slice::from_ref(&lock),
            &[],
        )
        .unwrap();
        let chain = &idle_graph.chains[0];
        assert_eq!(chain.head_kind, HeadKind::IdleInTransaction);
        assert_eq!(chain.wait_type.as_deref(), Some("CUSTOM_READ_LOCK"));
        assert!(chain.advice.contains("Configure custom_idle_tx_timeout."));

        let running_graph = analyze_graph_in(
            &classifier,
            &[session("1", "busy", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))],
            std::slice::from_ref(&lock),
            &[],
        )
        .unwrap();
        assert_eq!(running_graph.chains[0].head_kind, HeadKind::Running);
        assert!(running_graph.chains[0].advice.contains("Enable snapshot readers on the custom engine."));
    }
}
