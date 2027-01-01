//! Parse saved SQL Server graphs and native event envelopes without I/O.
use culprit_model::{
    ClientName, Error, QueryHash, Result,
    deadlock::{
        Deadlock, DeadlockIdentity, DeadlockParticipant, DeadlockPolicy, DeadlockProcess, DeadlockResource, LockHolder,
        classify_for,
    },
    message,
    plan::deadlock::redact_for_policy,
    t,
};

use super::{invalid_data, native_clock::canonical_time};
use roxmltree::{Document, Node};
use std::collections::BTreeSet;

/// Every deadlock report in `xml`: a saved .xdl (`<deadlock-list>` or `<deadlock>`), a system_health event, or a ring buffer.
pub fn parse_deadlock_xml(xml: &str, source: &str) -> Result<Vec<Deadlock>> {
    parse_with_time(xml, source, None)
}

/// The deadlocks of one report. SQL Server writes one for all deadlocks that it finds at once.
pub fn separate(report: Deadlock) -> Vec<Deadlock> {
    report.separate(classify)
}

pub fn parse_with_time(xml: &str, source: &str, native_at: Option<&str>) -> Result<Vec<Deadlock>> {
    parse_with_time_observed(xml, source, native_at, |_| {})
}

/// Observe only classified XML parse failures, with positions from the original document.
pub fn parse_with_time_observed(
    xml: &str,
    source: &str,
    native_at: Option<&str>,
    observe: impl FnOnce(super::XmlFailure) + Send,
) -> Result<Vec<Deadlock>> {
    // The XEL reader supplies its documented UTC clock. Imported XML needs an explicit offset of its own.
    let native_at = native_at.map(canonical_time).transpose()?;
    let (xml, original) = super::xml::document_text(xml);
    super::xml::read(xml, |doc| {
        let doc = doc.map_err(|e| {
            let error = if original { e } else { e.without_position() };
            observe(error);
            Error::invalid(message!("provider.mssql.deadlocks.unreadable", error = error.message()))
        })?;
        deadlock_graphs(&doc, source, native_at.as_deref(), None)
    })
}

pub(super) fn parse_pasted(xml: &str, clock: Option<chrono::FixedOffset>) -> Result<Vec<Deadlock>> {
    let (xml, original) = super::xml::document_text(xml);
    super::xml::read(xml, |doc| {
        let doc = doc.map_err(|e| {
            let error = if original { e } else { e.without_position() };
            Error::invalid(message!("provider.mssql.deadlocks.unreadable", error = error.message()))
        })?;
        Ok(deadlock_graphs(&doc, "pasted", None, clock)?.into_iter().flat_map(separate).collect())
    })
}

fn deadlock_graphs(
    doc: &Document,
    source: &str,
    native_at: Option<&str>,
    clock: Option<chrono::FixedOffset>,
) -> Result<Vec<Deadlock>> {
    require_declared_graphs(doc)?;
    let mut out = Vec::new();
    for node in doc.descendants().filter(|n| n.has_tag_name("deadlock")) {
        // Ring buffers hold every kind of event; only deadlock reports carry a <deadlock>.
        let at = node
            .ancestors()
            .find(|a| a.has_tag_name("event"))
            .and_then(|e| e.attribute("timestamp"))
            .map(|at| {
                canonical_time(at).or_else(|error| {
                    let Some(offset) = clock else { return Err(error) };
                    let at = culprit_model::time::parse_local_time(at)
                        .and_then(|local| local.and_local_timezone(offset).single())
                        .ok_or(error)?;
                    canonical_time(&at.to_rfc3339())
                })
            })
            .transpose()?;
        if at.as_deref().zip(native_at).is_some_and(|(event, native)| event != native) {
            return Err(invalid_data());
        }
        let at = at.or_else(|| native_at.map(str::to_owned));
        out.push(parse_deadlock_node(node, source, at).ok_or_else(invalid_data)?);
    }
    if out.is_empty() && !doc.descendants().any(|n| n.has_tag_name("RingBufferTarget") || n.has_tag_name("event")) {
        return Err(Error::invalid(t!("provider.mssql.deadlocks.no_graph"))
            .with_hint(t!("provider.mssql.deadlocks.no_graph.hint")));
    }
    Ok(out)
}

fn require_declared_graphs(doc: &Document) -> Result<()> {
    for event in doc.descendants().filter(|node| {
        node.has_tag_name("event")
            && matches!(node.attribute("name"), Some("xml_deadlock_report" | "database_xml_deadlock_report"))
    }) {
        let has_graph = event.descendants().any(|node| {
            node.has_tag_name("deadlock")
                && node.ancestors().find(|ancestor| ancestor.has_tag_name("event")) == Some(event)
        });
        if !has_graph {
            return Err(invalid_data());
        }
    }
    Ok(())
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|c| c.has_tag_name(name))
}

fn text_of(node: Node) -> Option<String> {
    let text: String = node.descendants().filter(|n| n.is_text()).filter_map(|n| n.text()).collect();
    let text = text.trim();
    // XML admission bounds the whole graph. A premature cut here can turn a qualified
    // database name into a bare identifier before the shared statement redactor sees it.
    (!text.is_empty() && !text.eq_ignore_ascii_case("unknown")).then(|| text.to_owned())
}

/// SQL Server reports up to four components here. A dot inside brackets belongs to the name.
fn object_of(name: &str) -> Option<String> {
    culprit_model::plan::sanitize_deadlock_identifier(name, crate::PLAN_POLICY.grammar())
}

fn attr(node: Node, name: &str) -> Option<String> {
    node.attribute(name).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

/// What a graph says about the statement with which a process waited.
struct Ran {
    text: Option<String>,
    query_hash: Option<QueryHash>,
    is_only_batch: bool,
    procedure: Option<String>,
}

impl Ran {
    /// The first frame is the statement that waited, and the next ones called it. Azure SQL Database often gives a frame only
    /// its hash. Then what the session sent is the only text, and it can hold more than that statement.
    fn of(process: Node) -> Self {
        let stack = child(process, "executionStack");
        let mut frames =
            stack.into_iter().flat_map(|stack| stack.children().filter(|frame| frame.has_tag_name("frame")));
        let waited = frames.clone().next();
        let shown = frames.find_map(|frame| text_of(frame).map(|text| (frame, text)));
        let procedure = shown
            .as_ref()
            .and_then(|(frame, _)| attr(*frame, "procname"))
            .filter(|name| !matches!(name.to_ascii_lowercase().as_str(), "adhoc" | "unknown"))
            .and_then(|name| object_of(&name));
        let is_its_own = shown.as_ref().map(|(frame, _)| *frame) == waited;
        let text = shown.map(|(_, text)| text).or_else(|| child(process, "inputbuf").and_then(text_of));
        Self {
            is_only_batch: !is_its_own && text.is_some(),
            text,
            query_hash: waited.and_then(|frame| QueryHash::read(&attr(frame, "queryhash")?)),
            procedure,
        }
    }
}

/// The times at which a session began its transaction and its batch, on the server's clock.
const CLOCKS: [&str; 2] = ["lasttranstarted", "lastbatchstarted"];
/// What else SQL Server says of a process that names it and nothing that somebody typed or stored. The time that it waited
/// tells two deadlocks of one parallel query apart.
const NUMBERS: [&str; 6] = ["id", "spid", "ecid", "xactid", "logused", "waittime"];

/// SQL Server writes all of this into the graph itself, so a saved .xdl without its event has the same ID as the event in
/// the files or the ring buffer. A `waitresource` isn't taken, because it has the hash of a key's values. Only a graph
/// without any clock needs the time of its event.
fn identity(node: Node, victims: &BTreeSet<String>, at: Option<&str>) -> DeadlockIdentity {
    let children = |list: &str| child(node, list).into_iter().flat_map(|list| list.children()).filter(Node::is_element);
    let processes = || children("process-list").filter(|child| child.has_tag_name("process"));
    let numbers = |process: Node| {
        CLOCKS.iter().chain(&NUMBERS).filter_map(|name| Some((*name, attr(process, name)?))).collect::<Vec<_>>()
    };
    let has_clock = processes().any(|process| CLOCKS.iter().any(|clock| attr(process, clock).is_some()));
    DeadlockIdentity {
        at: at.filter(|_| !has_clock).map(str::to_owned),
        participants: processes()
            .map(|process| DeadlockParticipant {
                victim: attr(process, "id").is_some_and(|id| victims.contains(&id)),
                numbers: numbers(process),
            })
            .collect(),
        locks: children("resource-list")
            .filter_map(|lock| Some(format!("{} {}", lock.tag_name().name(), attr(lock, "id")?)))
            .collect(),
    }
}

/// Decode one supplied graph. Native adapters validate their event clock and position before calling this parser.
pub fn parse_deadlock_node(node: Node, source: &str, at: Option<String>) -> Option<Deadlock> {
    let mut victims: BTreeSet<String> = child(node, "victim-list")
        .map(|v| v.children().filter(|c| c.has_tag_name("victimProcess")).filter_map(|c| attr(c, "id")).collect())
        .unwrap_or_default();
    if let Some(v) = attr(node, "victim") {
        victims.insert(v);
    }
    let processes: Vec<DeadlockProcess> = child(node, "process-list")?
        .children()
        .filter(|c| c.has_tag_name("process"))
        .map(|p| {
            let id = attr(p, "id").unwrap_or_default();
            let ran = Ran::of(p);
            DeadlockProcess {
                victim: victims.contains(&id),
                session: attr(p, "spid"),
                statement: ran.text,
                statement_is_cut: false,
                query_hash: ran.query_hash,
                is_only_batch: ran.is_only_batch,
                procedure: ran.procedure,
                login: attr(p, "loginname").map(ClientName::from),
                host: attr(p, "hostname").map(ClientName::from),
                application: attr(p, "clientapp").map(ClientName::from),
                database: attr(p, "currentdbname"),
                isolation: attr(p, "isolationlevel").map(|i| i.split(" (").next().unwrap_or(&i).to_string()),
                wait_mode: attr(p, "lockMode"),
                log_used: attr(p, "logused").and_then(|v| v.parse().ok()),
                id,
            }
        })
        .collect();
    if processes.is_empty() {
        return None;
    }
    let resources: Vec<DeadlockResource> = child(node, "resource-list")
        .map(|list| {
            list.children()
                .filter(|c| c.is_element())
                .enumerate()
                .map(|(i, r)| {
                    let holders = |list: &str, item: &str| -> Vec<LockHolder> {
                        child(r, list)
                            .map(|l| {
                                l.children()
                                    .filter(|c| c.has_tag_name(item))
                                    .filter_map(|c| Some(LockHolder { process: attr(c, "id")?, mode: attr(c, "mode") }))
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    DeadlockResource {
                        id: attr(r, "id").unwrap_or_else(|| format!("{}{i}", r.tag_name().name())),
                        kind: r.tag_name().name().to_string(),
                        object: attr(r, "objectname").and_then(|o| object_of(&o)),
                        index: attr(r, "indexname"),
                        holders: holders("owner-list", "owner"),
                        waiters: holders("waiter-list", "waiter"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let id = identity(node, &victims, at.as_deref()).id();
    let mut d = Deadlock::with_id(id, source, at, processes, resources);
    classify(&mut d);
    Some(d)
}

fn deadlock_policy() -> DeadlockPolicy {
    let policy = &crate::profile::PLAN;
    let syntax = &crate::advice_fragments::ADVICE_SYNTAX;
    DeadlockPolicy {
        owner: Some(crate::ID),
        key_lookup_avoided_by_row_versions: policy.deadlock_key_lookup_avoided_by_row_versions,
        write_lock_hint_sql: syntax.deadlock_write_lock_hint,
        rcsi_sql: syntax.deadlock_rcsi,
        retry_detail: policy.deadlock_retry_detail.as_ref().map(culprit_model::TextSpec::to_message),
    }
}

fn classify(deadlock: &mut Deadlock) {
    classify_for(deadlock_policy(), deadlock);
}

pub(super) fn redact(deadlock: &mut Deadlock) {
    redact_for_policy(&crate::PLAN_POLICY, deadlock);
}

#[cfg(test)]
mod tests;
