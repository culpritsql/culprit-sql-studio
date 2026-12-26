//! Only a closed two-capture owner may present a retained closure as bound to its original participant.

use crate::presentation::mask::{project_report_text, shown_wait};
use crate::{LocalActivityRead, LocalBlockingAnalysis};
use culprit_check_kit::presentation::activity::mask_activity_key;
use culprit_core::{
    MetadataQueueReport,
    blocking::{BlockNode, BlockingChain, LockWait, MetadataQueueResource},
    telemetry::*,
};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use culprit_model::without_secrets;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::{ActivityWaitOwner, BlockingObservation};
use serde_json::{Value, json};

use super::ENTRY_LIMIT;
const NODE_LIMIT: usize = 5;

pub(super) fn captured_with(analysis: &LocalBlockingAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    let report = analysis.report();
    let redacted = policy.filter(|policy| !policy.allows_original());
    let original = analysis.original().frame()?;
    let followup = analysis.followup().frame()?;
    let original_participant = super::context::referenced_participant_with(&original, &report.original, policy)?;
    let relationships = report
        .relationships
        .iter()
        .take(ENTRY_LIMIT)
        .map(|edge| match redacted {
            Some(policy) => BlockingObservation {
                waiter: mask_activity_key(&edge.waiter),
                owner: mask_wait_owner(&edge.owner, policy),
                owner_observed: edge.owner_observed,
            },
            None => edge.clone(),
        })
        .collect::<Vec<_>>();
    let chains = report
        .blocking
        .iter()
        .flat_map(|blocking| &blocking.chains)
        .take(ENTRY_LIMIT)
        .map(|chain| chain_value(analysis.followup(), &followup, chain, policy))
        .collect::<Result<Vec<_>>>()?;
    let available_chains = report.blocking.as_ref().map_or(0, |blocking| blocking.chains.len());
    let project = |value: &culprit_model::i18n::ReportText| match redacted {
        Some(policy) => project_report_text(value, policy),
        None => value.clone(),
    };
    let title = project(&report.title);
    let summary_text = project(&report.summary);
    let limitations = report.limitations.iter().map(project).collect::<Vec<_>>();
    let investigation = project(&report.investigation);
    let verify = project(&report.verify);
    let source_reason = report.source_reason.as_ref().map(&project);
    let metadata_queue = match redacted {
        Some(policy) => redacted_metadata_queue(&report.metadata_queue, policy),
        None => json!(report.metadata_queue),
    };
    Ok(json!({
        "blocking": {
            "title": title, "summary": summary_text, "limitations": limitations,
            "investigation": investigation, "verify": verify,
            "historical_context": true, "original_authenticated": true,
            "original_participant_context":original_participant,
            "binding": report.binding, "membership": report.membership,
            "request_end": report.request_end, "closure": report.closure,
            "source_state": report.source_state, "source_reason": source_reason,
            "read_complete": report.read_complete, "native_rows": report.native_rows,
            "observed_rows": report.observed_rows,
            "relationships_available": report.relationships.len(),
            "relationships_presented": relationships.len(),
            "relationships_omitted": report.relationships.len().saturating_sub(relationships.len()),
            "relationships": relationships,
            "metadata_queue": metadata_queue,
            "waiting": report.blocking.as_ref().map(|blocking| blocking.waiting),
            "chains_available": available_chains, "chains_presented": chains.len(),
            "chains_omitted": available_chains.saturating_sub(chains.len()), "chains": chains,
        },
        "original": input(analysis.original())?,
        "followup": input(analysis.followup())?,
        "local_verification_bytes": analysis.bytes_read(),
    }))
}

fn mask_wait_owner(owner: &ActivityWaitOwner, policy: SqlDisclosure) -> ActivityWaitOwner {
    if policy.allows_original() {
        return owner.clone();
    }
    match owner {
        ActivityWaitOwner::Session { id, generation } => ActivityWaitOwner::Session {
            id: without_secrets(id).into_owned(),
            generation: generation.as_deref().map(|value| without_secrets(value).into_owned()),
        },
        ActivityWaitOwner::Transaction { native_id, owner } => {
            ActivityWaitOwner::Transaction { native_id: without_secrets(native_id).into_owned(), owner: *owner }
        }
        ActivityWaitOwner::Unknown { native_id, reason } => {
            ActivityWaitOwner::Unknown { native_id: without_secrets(native_id).into_owned(), reason: *reason }
        }
    }
}

fn mask_lock_wait(lock: &LockWait) -> Value {
    json!({
        "session": without_secrets(&lock.session).into_owned(),
        "mode": lock.mode,
        "resource": lock.resource,
        "object": lock.object.as_deref().map(|value| without_secrets(value).into_owned()),
        "index": lock.index.as_deref().map(|value| without_secrets(value).into_owned()),
        "native": Value::Null,
    })
}

fn redacted_metadata_queue(report: &MetadataQueueReport, policy: SqlDisclosure) -> Value {
    let candidates = report
        .evidence
        .candidates
        .iter()
        .map(|candidate| {
            let mask_actor = |actor: &culprit_model::blocking::MetadataQueueCandidateActor| {
                json!({
                    "actor": mask_activity_key(&actor.actor),
                    "modes": actor.modes,
                    "durations": actor.durations,
                    "requesting_events": actor
                        .requesting_events
                        .iter()
                        .map(|event| without_secrets(event).into_owned())
                        .collect::<Vec<_>>(),
                })
            };
            json!({
                "key": without_secrets(&candidate.key).into_owned(),
                "observed_at": candidate.observed_at,
                "resource": {
                    "object_type": candidate.resource.object_type,
                    "schema": without_secrets(&candidate.resource.schema).into_owned(),
                    "name": without_secrets(&candidate.resource.name).into_owned(),
                },
                "affected": mask_activity_key(&candidate.affected),
                "requested_mode": candidate.requested_mode,
                "pending_exclusive": candidate.pending_exclusive.iter().map(mask_actor).collect::<Vec<_>>(),
                "granted_holders": candidate.granted_holders.iter().map(mask_actor).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let cascades = report
        .evidence
        .cascades
        .iter()
        .map(|cascade| {
            let resource = match &cascade.resource {
                MetadataQueueResource::PostgresRelation(tag) => json!({
                    "kind": "postgres-relation",
                    "native": {
                        "database_oid": without_secrets(&tag.database_oid).into_owned(),
                        "relation_oid": without_secrets(&tag.relation_oid).into_owned(),
                    },
                }),
                MetadataQueueResource::MssqlObject(tag) => json!({
                    "kind": "mssql-object",
                    "native": {
                        "resource_type": tag.resource_type,
                        "subtype": tag.subtype,
                        "database_id": Value::Null,
                        "description": tag.description.as_deref().map(|value| policy.opaque(value)),
                        "associated_entity_id": without_secrets(&tag.associated_entity_id).into_owned(),
                        "lock_partition": tag.lock_partition,
                        "created_without_offset": tag.created_without_offset,
                    },
                }),
            };
            json!({
                "key": without_secrets(&cascade.key).into_owned(),
                "observed_at": cascade.observed_at,
                "resource": resource,
                "object_label": cascade.object_label.as_deref().map(|label| without_secrets(label).into_owned()),
                "gatekeeper": mask_activity_key(&cascade.gatekeeper),
                "requested_mode": cascade.requested_mode,
                "holders": cascade.holders.iter().map(|holder| json!({
                    "actor": mask_activity_key(&holder.actor),
                    "granted_modes": holder.granted_modes,
                })).collect::<Vec<_>>(),
                "affected": cascade.affected.iter().map(|affected| json!({
                    "actor": mask_activity_key(&affected.actor),
                    "requested_mode": affected.requested_mode,
                })).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let explanations = report
        .explanations
        .iter()
        .map(|explanation| {
            json!({
                "key": without_secrets(&explanation.key).into_owned(),
                "victim_summary": project_report_text(&explanation.victim_summary, policy),
                "mechanism": project_report_text(&explanation.mechanism, policy),
                "investigation": project_report_text(&explanation.investigation, policy),
                "verify": project_report_text(&explanation.verify, policy),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "evidence": {
            "status": report.evidence.status,
            "candidates": candidates,
            "cascades": cascades,
            "issues": report.evidence.issues,
        },
        "summary": project_report_text(&report.summary, policy),
        "explanations": explanations,
        "limitations": report.limitations.iter().map(|line| project_report_text(line, policy)).collect::<Vec<_>>(),
    })
}

fn input(read: &LocalActivityRead) -> Result<Value> {
    let source = read.source();
    let native = source.observation.activity().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let context = source.activity_read_context()?;
    Ok(json!({
        "reference": reference(read, "capture"),
        "native_read_bounds": {"from":native.observed_from,"until":native.observed_until},
        "native_observed_at":native.at, "scope":native.scope,
        "database_writable":native.database_writable,
        "qualified_local_owner":context.has_qualified_local_owner(),
        "population":native.population, "native_rows":native.native_rows,
        "retained_rows":native.observations, "read_complete":true,
        "native_source_state":native.coverage.state, "native_source_records":native.coverage.records,
        "native_source_complete":native.coverage.complete_scope,
        "native_error_code":native.coverage.error_code, "native_stopped":native.coverage.stopped,
        "collected_from":read.collected_from(), "collected_until":read.collected_until(),
        "local_verification_bytes":read.bytes_read(),
    }))
}

fn chain_value(
    read: &LocalActivityRead,
    frame: &ActivityFrameEvidence<'_>,
    chain: &BlockingChain,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let redacted = policy.filter(|policy| !policy.allows_original());
    let mut pending = vec![(&chain.tree, None)];
    let mut available = 0usize;
    let mut nodes = Vec::new();
    while let Some((node, parent)) = pending.pop() {
        available += 1;
        if nodes.len() < NODE_LIMIT {
            nodes.push(node_value(read, frame, node, parent, policy)?);
        }
        pending.extend(node.children.iter().rev().map(|child| (child, Some(node.key.as_str()))));
    }
    let [headline, advice] = [&chain.headline, &chain.advice].map(|words| match redacted {
        Some(policy) => policy.report_text(words),
        None => words.clone(),
    });
    Ok(json!({
        "reference":reference(read, &chain.tree.key), "head_kind":chain.head_kind,
        "headline":headline, "advice":advice, "waiters":chain.waiters,
        "longest_wait_ms":chain.longest_wait_ms, "head_ms":chain.head_ms,
        "transaction_ms":chain.transaction_ms, "wait_type":chain.wait_type,
        "nodes_available":available, "nodes_presented":nodes.len(),
        "nodes_omitted":available.saturating_sub(nodes.len()), "nodes":nodes,
    }))
}

fn node_value(
    read: &LocalActivityRead,
    frame: &ActivityFrameEvidence<'_>,
    node: &BlockNode,
    parent: Option<&str>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let redacted = policy.filter(|policy| !policy.allows_original());
    let participant = node
        .context
        .as_ref()
        .map(|session| {
            let key = session.activity_key.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?;
            super::context::graph_participant_with(frame, key, session.sql_context, policy)
        })
        .transpose()?;
    let statement = participant.as_ref().and_then(|context| context.get("statement"));
    let preview = statement.and_then(|statement| statement.get("preview")).and_then(Value::as_str);
    let truncated =
        statement.and_then(|statement| statement.get("preview_truncated")).and_then(Value::as_bool) == Some(true);
    let session = match redacted {
        Some(_) => without_secrets(&node.session).into_owned(),
        None => node.session.clone(),
    };
    let owner = match redacted {
        Some(policy) => node.owner.as_ref().map(|owner| mask_wait_owner(owner, policy)),
        None => node.owner.clone(),
    };
    let lock = match redacted {
        Some(_) => node.lock.as_ref().map(mask_lock_wait),
        None => node.lock.as_ref().map(|lock| json!(lock)),
    };
    let waits_for = match redacted {
        Some(policy) => node.waits_for.as_ref().map(|words| shown_wait(words, node.context.as_ref(), policy)),
        None => node.waits_for.clone(),
    };
    Ok(json!({
        "reference":reference(read, &node.key), "parent":parent.map(|parent|reference(read, parent)),
        "session":session, "owner":owner, "transaction":node.transaction, "lock":lock, "waits_for":waits_for,
        "context_available":node.context.is_some(),
        "participant_context":participant,
        "state":node.context.as_ref().map(|context| &context.state),
        "maintenance":node.context.as_ref().and_then(|context|context.maintenance),
        "sql_preview":preview,
        "sql_preview_truncated":truncated,
    }))
}

fn reference(read: &LocalActivityRead, key: &str) -> String {
    let capture = read.capture();
    digest(
        format!(
            "local-blocking:{}:{}:{}:{key}",
            capture.manifest_sha256.as_str(),
            capture.source_scope_id,
            capture.capture.observation_id
        )
        .as_bytes(),
    )
}
