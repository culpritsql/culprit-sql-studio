//! Engine-independent blocking chain analysis, lock-mode wording, and head-blocker classification.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use culprit_model::{Profile, format, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Session;
use crate::activity::{ActivityWaitOwner, LockWait};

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

#[derive(Clone, Debug, PartialEq)]
pub struct BlockNodeData<Native> {
    pub key: String,
    pub session: String,
    pub owner: Option<ActivityWaitOwner>,
    pub context: Option<Session>,
    pub lock: Option<LockWait<Native>>,
    pub waits_for: Option<String>,
    pub children: Vec<BlockNodeData<Native>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockingChainData<Native> {
    pub head: String,
    pub head_kind: HeadKind,
    pub head_ms: Option<f64>,
    pub transaction_ms: Option<f64>,
    pub waiters: u32,
    pub longest_wait_ms: Option<f64>,
    pub wait_type: Option<String>,
    pub lock: Option<LockWait<Native>>,
    pub headline: String,
    pub advice: String,
    pub tree: BlockNodeData<Native>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockingGraph<Native> {
    pub chains: Vec<BlockingChainData<Native>>,
    pub waiting: u32,
}

pub fn analyze_graph_in<Native: Clone>(
    profile: &Profile,
    sessions: &[Session],
    locks: &[LockWait<Native>],
    unqualified_owner_ids: &[String],
) -> Option<BlockingGraph<Native>> {
    let contexts = qualified_contexts(sessions, unqualified_owner_ids);
    let lock_of: HashMap<&str, &LockWait<Native>> = locks.iter().map(|l| (l.session.as_str(), l)).collect();
    let mut children: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for s in sessions {
        if let Some(blocker) = s.blocked_by.as_deref().filter(|b| *b != s.id) {
            children.entry(blocker).or_default().insert(&s.id);
        }
    }
    build_graph_in(profile, &children, &contexts, &lock_of)
}

pub fn build_graph_in<'a, Native: Clone>(
    profile: &Profile,
    children: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    contexts: &HashMap<&str, &Session>,
    lock_of: &HashMap<&str, &LockWait<Native>>,
) -> Option<BlockingGraph<Native>> {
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

    let mut chains: Vec<BlockingChainData<Native>> = heads
        .into_iter()
        .map(|head| {
            let mut seen = BTreeSet::new();
            let mut ancestors = BTreeSet::new();
            let tree = node(head, children, lock_of, contexts, &mut seen, &mut ancestors, true);
            build_chain_in(profile, head, tree)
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
    Some(BlockingGraph { chains, waiting })
}

fn qualified_contexts<'a>(sessions: &'a [Session], unqualified_owner_ids: &[String]) -> HashMap<&'a str, &'a Session> {
    let mut unique = HashMap::new();
    for session in sessions {
        unique.entry(session.id.as_str()).and_modify(|context| *context = None).or_insert(Some(session));
    }
    unique
        .into_iter()
        .filter(|(id, _)| !unqualified_owner_ids.iter().any(|unqualified| unqualified.as_str() == *id))
        .filter_map(|(id, context)| context.map(|session| (id, session)))
        .collect()
}

fn collect<'a>(id: &'a str, children: &BTreeMap<&'a str, BTreeSet<&'a str>>, placed: &mut BTreeSet<&'a str>) {
    if !placed.insert(id) {
        return;
    }
    for child in children.get(id).into_iter().flatten() {
        collect(child, children, placed);
    }
}

fn node<'a, Native: Clone>(
    id: &'a str,
    children: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    lock_of: &HashMap<&str, &LockWait<Native>>,
    contexts: &HashMap<&str, &Session>,
    seen: &mut BTreeSet<&'a str>,
    ancestors: &mut BTreeSet<&'a str>,
    head: bool,
) -> BlockNodeData<Native> {
    let children_nodes = if seen.insert(id) {
        ancestors.insert(id);
        let kids =
            children.get(id).into_iter().flatten().filter(|c| !ancestors.contains(**c)).copied().collect::<Vec<_>>();
        let nodes = kids.into_iter().map(|c| node(c, children, lock_of, contexts, seen, ancestors, false)).collect();
        ancestors.remove(id);
        nodes
    } else {
        Vec::new()
    };
    let context = contexts.get(id).map(|session| (*session).clone());
    let lock = if head { None } else { lock_of.get(id).map(|l| (*l).clone()) };
    let waits_for =
        if head { None } else { lock_phrase(context.as_ref().and_then(|s| s.wait.as_deref()), lock.as_ref()) };
    BlockNodeData {
        key: id.to_string(),
        session: id.to_string(),
        owner: None,
        context,
        lock,
        waits_for,
        children: children_nodes,
    }
}

fn descendants<Native>(node: &BlockNodeData<Native>) -> Vec<&BlockNodeData<Native>> {
    let mut out = Vec::new();
    for child in &node.children {
        out.push(child);
        out.extend(descendants(child));
    }
    out
}

fn most_common<T: Clone + Ord>(items: impl Iterator<Item = T>) -> Option<T> {
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    counts.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0))).map(|(k, _)| k)
}

/// The kind of statement a session runs ("SELECT", "UPDATE"): SQL Server's command says it; MySQL's says only "Query",
/// so the statement's first keyword does.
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

fn head_kind(session: Option<&Session>) -> HeadKind {
    let Some(s) = session else {
        return HeadKind::Unknown;
    };
    let state = s.state.to_ascii_lowercase();
    if state.contains("idle in transaction") {
        return HeadKind::IdleInTransaction;
    }
    // SQL Server: a sleeping session with an open transaction.
    if (state == "sleeping" || state == "idle") && s.transaction_ms.is_some() {
        return HeadKind::IdleInTransaction;
    }
    if matches!(state.as_str(), "sleeping" | "idle" | "dormant") {
        return HeadKind::Idle;
    }
    HeadKind::Running
}

/// What kind of lock, in words a non-DBA reads: `LCK_M_U` → "an update lock", `X,REC_NOT_GAP` → "an exclusive row lock",
/// a Postgres `ShareLock` on a transaction id → "a row lock".
pub fn lock_kind<Native>(wait_type: Option<&str>, lock: Option<&LockWait<Native>>) -> Option<String> {
    // A lock of `strength` over `scope` (`none` when the mode says no more): "an exclusive row lock".
    let mode_lock = |strength: &str, scope: &str| match strength {
        "X" => Some(t!("core.blocking.lock.exclusive", scope = scope)),
        "S" => Some(t!("core.blocking.lock.shared", scope = scope)),
        "IX" => Some(t!("core.blocking.lock.intent_exclusive", scope = scope)),
        "IS" => Some(t!("core.blocking.lock.intent_shared", scope = scope)),
        "U" => Some(t!("core.blocking.lock.update", scope = scope)),
        _ => None,
    };
    if let Some(w) = wait_type.filter(|w| w.starts_with("LCK_M_")) {
        let mode = &w["LCK_M_".len()..];
        return Some(match mode {
            "S" | "U" | "X" | "IS" | "IX" => mode_lock(mode, "none").unwrap_or_default(),
            "IU" => t!("core.blocking.lock.intent_update"),
            "SIX" | "SIU" | "UIX" => t!("core.blocking.lock.shared_and_intent"),
            "SCH_S" => t!("core.blocking.lock.schema_stability"),
            "SCH_M" => t!("core.blocking.lock.schema_change"),
            "BU" => t!("core.blocking.lock.bulk_load"),
            m if m.starts_with("R") => t!("core.blocking.lock.key_range"),
            _ => t!("core.blocking.lock.any"),
        });
    }
    let lock = lock?;
    if matches!(lock.resource.as_deref(), Some("transactionid") | Some("tuple")) {
        return Some(t!("core.blocking.lock.row"));
    }
    let mode = lock.mode.as_deref()?;
    // MySQL performance_schema modes: X, S, IX, IS, plus REC_NOT_GAP / GAP / INSERT_INTENTION.
    let parts: Vec<&str> = mode.split(',').map(str::trim).collect();
    let base = parts.first().copied().unwrap_or("");
    let has = |p: &str| parts.iter().any(|x| x.eq_ignore_ascii_case(p));
    let scope = if has("INSERT_INTENTION") {
        "insert_intention"
    } else if has("GAP") {
        "gap"
    } else if has("REC_NOT_GAP") {
        "row"
    } else if lock
        .resource
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("TABLE") || r.eq_ignore_ascii_case("OBJECT"))
    {
        "table"
    } else {
        "none"
    };
    if let Some(words) = mode_lock(base, scope) {
        return Some(words);
    }
    // Postgres table locks: AccessExclusiveLock, ShareRowExclusiveLock, …
    Some(match mode {
        "AccessExclusiveLock" => t!("core.blocking.lock.table_wide_exclusive"),
        m if m.ends_with("Lock") => t!("core.blocking.lock.named", mode = m),
        m => t!("core.blocking.lock.named_mode", mode = m),
    })
}

/// "an update lock on shop.orders", "a row lock on public.orders", "an exclusive row lock on shop.orders".
pub fn lock_phrase<Native>(wait_type: Option<&str>, lock: Option<&LockWait<Native>>) -> Option<String> {
    let object = lock.and_then(|l| l.object.as_deref());
    match (lock_kind(wait_type, lock), object) {
        (Some(kind), Some(object)) => Some(t!("core.blocking.lock.on", lock = kind, object = object)),
        (Some(kind), None) => Some(kind),
        (None, Some(object)) => Some(t!("core.blocking.lock.any_on", object = object)),
        (None, None) => wait_type.map(str::to_string),
    }
}

pub fn build_chain_in<Native: Clone>(
    profile: &Profile,
    head: &str,
    tree: BlockNodeData<Native>,
) -> BlockingChainData<Native> {
    let session = tree.context.as_ref();
    let kind = head_kind(session);
    let all = descendants(&tree);
    let waiters = all.iter().map(|node| node.key.as_str()).collect::<BTreeSet<_>>().len() as u32;
    let longest_wait_ms = all
        .iter()
        .filter_map(|n| n.context.as_ref().and_then(|s| s.wait_ms.or(s.elapsed_ms)))
        .fold(None, |acc: Option<f64>, v| Some(acc.map_or(v, |a| a.max(v))));
    // MySQL's "wait" is the processlist state (updating, statistics), not a wait type; the lock says it better.
    let wait_type = if !profile.session_wait_reports_lock_type() {
        None
    } else {
        most_common(tree.children.iter().filter_map(|n| n.context.as_ref().and_then(|s| s.wait.clone())))
    };
    let lock = most_common(
        tree.children
            .iter()
            .filter_map(|n| n.lock.as_ref())
            .map(|l| (l.object.clone(), l.mode.clone(), l.resource.clone())),
    )
    .and_then(|(object, mode, resource)| {
        tree.children
            .iter()
            .filter_map(|n| n.lock.as_ref())
            .find(|l| (&l.object, &l.mode, &l.resource) == (&object, &mode, &resource))
            .cloned()
    });
    let head_ms = session.and_then(|s| s.elapsed_ms);
    let transaction_ms = session.and_then(|s| s.transaction_ms);
    let behind = match lock_phrase(wait_type.as_deref(), lock.as_ref()) {
        Some(lock) => t!("core.blocking.behind_on", n = waiters, count = waiters.to_string(), lock = lock),
        None => t!("core.blocking.behind", n = waiters, count = waiters.to_string()),
    };
    let wait_type = wait_type.filter(|w| w.starts_with("LCK_M_") || w.starts_with("Lock"));
    let headline = match kind {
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
            // The verb is an SQL keyword (`SELECT`, `INSERT`), said as it is.
            let statement = match session.and_then(statement_verb) {
                Some(verb) => t!("core.blocking.statement_verb", verb = verb),
                None => t!("core.blocking.statement"),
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
    };
    let advice = advice(profile, kind, head, wait_type.as_deref());
    BlockingChainData {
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

fn advice(profile: &Profile, kind: HeadKind, head: &str, wait_type: Option<&str>) -> String {
    let readers = wait_type.is_some_and(|w| w == "LCK_M_S" || w == "LCK_M_IS");
    match kind {
        HeadKind::IdleInTransaction => {
            // How each engine keeps an idle transaction from holding its locks.
            let prevent = profile.idle_in_transaction_prevention_advice();
            [t!("core.blocking.advice.idle_in_transaction", head = head), prevent].join(" ")
        }
        HeadKind::Running => {
            let mut sentences = vec![t!("core.blocking.advice.running")];
            if readers && let Some(rcsi) = profile.reader_lock_rcsi_advice() {
                sentences.push(rcsi);
            }
            sentences.join(" ")
        }
        HeadKind::Idle => t!("core.blocking.advice.idle", head = head),
        HeadKind::Unknown => t!("core.blocking.advice.unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::{lock_kind, lock_phrase};
    use crate::activity::LockWait;

    #[test]
    fn lock_names_read_as_words() {
        let mysql: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("X,REC_NOT_GAP".into()),
            resource: Some("RECORD".into()),
            object: Some("shop.orders".into()),
            index: Some("PRIMARY".into()),
            native: None,
        };
        assert_eq!(lock_phrase(None, Some(&mysql)).unwrap(), "an exclusive row lock on shop.orders");
        assert_eq!(lock_phrase::<()>(Some("LCK_M_SCH_M"), None).unwrap(), "a schema-change lock");
        let gap = LockWait { mode: Some("X,GAP,INSERT_INTENTION".into()), ..mysql.clone() };
        assert_eq!(lock_kind(None, Some(&gap)).unwrap(), "an exclusive insert-intention lock");
        let ddl: LockWait<()> = LockWait {
            session: "1".into(),
            mode: Some("AccessExclusiveLock".into()),
            resource: Some("relation".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(lock_phrase(None, Some(&ddl)).unwrap(), "a table-wide exclusive lock on public.orders");
        assert_eq!(lock_phrase::<()>(Some("PAGEIOLATCH_SH"), None).unwrap(), "PAGEIOLATCH_SH");
    }

    #[test]
    fn postgres_row_locks_read_as_row_locks() {
        let l: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("ShareLock".into()),
            resource: Some("transactionid".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(lock_phrase(Some("Lock: transactionid"), Some(&l)).unwrap(), "a row lock on public.orders");
    }
}
