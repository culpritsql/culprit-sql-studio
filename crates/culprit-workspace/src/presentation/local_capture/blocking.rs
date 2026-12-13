//! Only a closed two-capture owner may present a retained closure as bound to its original participant.

use crate::presentation::mask::{IdentityMasker, mask_activity_key, project_report_text};
use crate::{LocalActivityRead, LocalBlockingAnalysis};
use culprit_core::{
    MetadataQueueReport,
    blocking::{BlockNode, BlockingChain, LockWait, MetadataQueueResource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::{ActivityWaitOwner, BlockingObservation};
use serde_json::{Value, json};

use super::ENTRY_LIMIT;
const NODE_LIMIT: usize = 5;

pub(super) fn captured_with(
    analysis: &LocalBlockingAnalysis,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let report = analysis.report();
    let redacted = policy.filter(|policy| !policy.allows_original());
    let original = analysis.original().frame()?;
    let followup = analysis.followup().frame()?;
    let original_participant =
        super::context::referenced_participant_with(&original, &report.original, policy, masker)?;
    let relationships = report
        .relationships
        .iter()
        .take(ENTRY_LIMIT)
        .map(|edge| match redacted {
            Some(policy) => BlockingObservation {
                waiter: mask_activity_key(&edge.waiter, policy, masker),
                owner: mask_wait_owner(&edge.owner, policy, masker),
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
        .map(|chain| chain_value(analysis.followup(), &followup, chain, policy, masker))
        .collect::<Result<Vec<_>>>()?;
    let available_chains = report.blocking.as_ref().map_or(0, |blocking| blocking.chains.len());
    let title = match redacted {
        Some(policy) => policy.opaque(&report.title).to_owned(),
        None => report.title.clone(),
    };
    let project = |value: &culprit_model::i18n::ReportText| match redacted {
        Some(policy) => project_report_text(value, policy, masker),
        None => value.clone(),
    };
    let summary_text = project(&report.summary);
    let limitations = report.limitations.iter().map(project).collect::<Vec<_>>();
    let investigation = project(&report.investigation);
    let verify = project(&report.verify);
    let source_reason = match redacted {
        Some(policy) => report.source_reason.as_deref().map(|reason| policy.opaque(reason).to_owned()),
        None => report.source_reason.clone(),
    };
    let metadata_queue = match redacted {
        Some(policy) => redacted_metadata_queue(&report.metadata_queue, policy, masker),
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
        "original": input(analysis.original(), policy, masker)?,
        "followup": input(analysis.followup(), policy, masker)?,
        "local_verification_bytes": analysis.bytes_read(),
    }))
}

fn mask_wait_owner(owner: &ActivityWaitOwner, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> ActivityWaitOwner {
    if policy.allows_original() {
        return owner.clone();
    }
    match owner {
        ActivityWaitOwner::Session { id, generation } => ActivityWaitOwner::Session {
            id: masker.mask(SensitiveKind::SessionId, id),
            generation: generation.as_deref().map(|value| masker.mask(SensitiveKind::SessionGeneration, value)),
        },
        ActivityWaitOwner::Transaction { native_id, owner } => ActivityWaitOwner::Transaction {
            native_id: masker.mask(SensitiveKind::NativeIdentity, native_id),
            owner: *owner,
        },
        ActivityWaitOwner::Unknown { native_id, reason } => ActivityWaitOwner::Unknown {
            native_id: masker.mask(SensitiveKind::NativeIdentity, native_id),
            reason: *reason,
        },
    }
}

fn mask_lock_wait(lock: &LockWait, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    json!({
        "session": masker.mask_if(policy, SensitiveKind::SessionId, &lock.session),
        "mode": lock.mode,
        "resource": lock.resource,
        "object": lock.object.as_deref().map(|value| masker.mask_if(policy, SensitiveKind::NativeIdentity, value)),
        "index": lock.index.as_deref().map(|value| masker.mask_if(policy, SensitiveKind::NativeIdentity, value)),
        "native": Value::Null,
    })
}

fn redacted_metadata_queue(report: &MetadataQueueReport, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let candidates = report
        .evidence
        .candidates
        .iter()
        .map(|candidate| {
            let mask_actor = |actor: &culprit_model::blocking::MetadataQueueCandidateActor| {
                json!({
                    "actor": mask_activity_key(&actor.actor, policy, masker),
                    "modes": actor.modes,
                    "durations": actor.durations,
                    "requesting_events": actor
                        .requesting_events
                        .iter()
                        .map(|event| masker.mask(SensitiveKind::NativeIdentity, event))
                        .collect::<Vec<_>>(),
                })
            };
            json!({
                "key": masker.mask(SensitiveKind::NativeIdentity, &candidate.key),
                "observed_at": candidate.observed_at,
                "resource": {
                    "object_type": candidate.resource.object_type,
                    "schema": masker.mask(SensitiveKind::NativeIdentity, &candidate.resource.schema),
                    "name": masker.mask(SensitiveKind::NativeIdentity, &candidate.resource.name),
                },
                "affected": mask_activity_key(&candidate.affected, policy, masker),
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
                        "database_oid": masker.mask(SensitiveKind::DatabaseName, &tag.database_oid),
                        "relation_oid": masker.mask(SensitiveKind::NativeIdentity, &tag.relation_oid),
                    },
                }),
                MetadataQueueResource::MssqlObject(tag) => json!({
                    "kind": "mssql-object",
                    "native": {
                        "resource_type": tag.resource_type,
                        "subtype": tag.subtype,
                        "database_id": Value::Null,
                        "description": tag.description.as_deref().map(|value| policy.opaque(value)),
                        "associated_entity_id": masker.mask(SensitiveKind::NativeIdentity, &tag.associated_entity_id),
                        "lock_partition": tag.lock_partition,
                        "created_without_offset": tag.created_without_offset,
                    },
                }),
            };
            json!({
                "key": masker.mask(SensitiveKind::NativeIdentity, &cascade.key),
                "observed_at": cascade.observed_at,
                "resource": resource,
                "object_label": cascade.object_label.as_deref().map(|label| masker.mask(SensitiveKind::NativeIdentity, label)),
                "gatekeeper": mask_activity_key(&cascade.gatekeeper, policy, masker),
                "requested_mode": cascade.requested_mode,
                "holders": cascade.holders.iter().map(|holder| json!({
                    "actor": mask_activity_key(&holder.actor, policy, masker),
                    "granted_modes": holder.granted_modes,
                })).collect::<Vec<_>>(),
                "affected": cascade.affected.iter().map(|affected| json!({
                    "actor": mask_activity_key(&affected.actor, policy, masker),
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
                "key": masker.mask(SensitiveKind::NativeIdentity, &explanation.key),
                "victim_summary": project_report_text(&explanation.victim_summary, policy, masker),
                "mechanism": project_report_text(&explanation.mechanism, policy, masker),
                "investigation": project_report_text(&explanation.investigation, policy, masker),
                "verify": project_report_text(&explanation.verify, policy, masker),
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
        "summary": policy.opaque(&report.summary),
        "explanations": explanations,
        "limitations": report.limitations.iter().map(|line| project_report_text(line, policy, masker)).collect::<Vec<_>>(),
    })
}

fn input(read: &LocalActivityRead, policy: Option<SqlDisclosure>, masker: &IdentityMasker<'_>) -> Result<Value> {
    let source = read.source();
    let native = source.observation.activity().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let context = source.activity_read_context()?;
    Ok(json!({
        "reference": reference(read, "capture", policy, masker),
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
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let redacted = policy.filter(|policy| !policy.allows_original());
    let mut pending = vec![(&chain.tree, None)];
    let mut available = 0usize;
    let mut nodes = Vec::new();
    while let Some((node, parent)) = pending.pop() {
        available += 1;
        if nodes.len() < NODE_LIMIT {
            nodes.push(node_value(read, frame, node, parent, policy, masker)?);
        }
        pending.extend(node.children.iter().rev().map(|child| (child, Some(node.key.as_str()))));
    }
    let headline = match redacted {
        Some(policy) => policy.opaque(&chain.headline).to_owned(),
        None => chain.headline.clone(),
    };
    let advice = match redacted {
        Some(policy) => policy.opaque(&chain.advice).to_owned(),
        None => chain.advice.clone(),
    };
    Ok(json!({
        "reference":reference(read, &chain.tree.key, policy, masker), "head_kind":chain.head_kind,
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
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let redacted = policy.filter(|policy| !policy.allows_original());
    let participant = node
        .context
        .as_ref()
        .map(|session| {
            let key = session.activity_key.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?;
            super::context::graph_participant_with(frame, key, session.sql_context, policy, masker)
        })
        .transpose()?;
    let statement = participant.as_ref().and_then(|context| context.get("statement"));
    let preview = statement.and_then(|statement| statement.get("preview")).and_then(Value::as_str);
    let truncated =
        statement.and_then(|statement| statement.get("preview_truncated")).and_then(Value::as_bool) == Some(true);
    let session = match redacted {
        Some(policy) => masker.mask_if(policy, SensitiveKind::SessionId, &node.session),
        None => node.session.clone(),
    };
    let owner = match redacted {
        Some(policy) => node.owner.as_ref().map(|owner| mask_wait_owner(owner, policy, masker)),
        None => node.owner.clone(),
    };
    let lock = match redacted {
        Some(policy) => node.lock.as_ref().map(|lock| mask_lock_wait(lock, policy, masker)),
        None => node.lock.as_ref().map(|lock| json!(lock)),
    };
    let waits_for = match redacted {
        Some(policy) => node.waits_for.as_deref().map(|value| policy.opaque(value).to_owned()),
        None => node.waits_for.clone(),
    };
    let state = match redacted {
        Some(policy) => node.context.as_ref().map(|context| policy.opaque(&context.state).to_owned()),
        None => node.context.as_ref().map(|context| context.state.clone()),
    };
    Ok(json!({
        "reference":reference(read, &node.key, policy, masker), "parent":parent.map(|parent|reference(read, parent, policy, masker)),
        "session":session, "owner":owner, "lock":lock, "waits_for":waits_for,
        "context_available":node.context.is_some(),
        "participant_context":participant,
        "state":state,
        "maintenance":node.context.as_ref().and_then(|context|context.maintenance),
        "sql_preview":preview,
        "sql_preview_truncated":truncated,
    }))
}

fn reference(
    read: &LocalActivityRead,
    key: &str,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> String {
    let capture = read.capture();
    let raw = format!(
        "local-blocking:{}:{}:{}:{key}",
        capture.manifest_sha256, capture.source_scope_id, capture.capture.observation_id
    );
    if policy.is_some_and(|policy| !policy.allows_original()) {
        masker.mask(SensitiveKind::NativeIdentity, &raw)
    } else {
        digest(raw.as_bytes())
    }
}
