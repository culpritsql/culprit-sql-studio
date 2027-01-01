//! Reuse a redacted body only after proving current visibility and the exact native revision.
//! Header pages and follow-up reads go through the same revision function.
use super::{StoredDefinition, optional_size, payload, priority::QueryCosts};
use crate::{
    query_store::{
        RuntimeMeasurement,
        identity::{plan_identity, query_identity},
        reads::{
            definitions::{Kind, PayloadRead, read_payload},
            payload::Payload,
        },
    },
    row::{NativeRow, integer, invalid_data as malformed, text},
    session::{ReadError, SqlServerSession},
};
use culprit_model::{
    Result,
    dialect::GrammarProfile,
    plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION},
};
use culprit_protocol::{
    CollectionStop, NativeReadContext, TelemetryStream, capture_digest,
    query_definitions::hydration::{
        BodyKind, BodyRead, BodyRequest, BodyVersion, DefinitionBody, HistoryDefinitions, MissingBody, ObservedBody,
    },
};
use std::collections::BTreeSet;

pub(super) struct Versions {
    index: HistoryDefinitions,
    owner: NativeReadContext,
    costs: QueryCosts,
    priority: BTreeSet<String>,
}

impl Versions {
    pub fn new(index: HistoryDefinitions, owner: NativeReadContext) -> Result<Self> {
        // A fresh observation supersedes any incomplete attempt on this acquisition.
        index.take_missing()?;
        Ok(Self { index, owner, costs: QueryCosts::default(), priority: BTreeSet::new() })
    }

    pub fn rank(&mut self, query: &str, measurement: &RuntimeMeasurement) -> Result<()> {
        self.costs.record(query, measurement)
    }

    pub fn freeze_priority(&mut self) {
        self.priority = std::mem::take(&mut self.costs).top_queries();
    }

    pub async fn attach(&self, rows: &[NativeRow], definitions: &mut [StoredDefinition], limit: usize) -> Result<()> {
        let mut keys = Vec::new();
        let mut eligible = Vec::new();
        for (row, definition) in rows.iter().zip(definitions) {
            let (kind, query) = match &*definition {
                StoredDefinition::Query(q) => (BodyKind::Query, &q.identity.query_id),
                StoredDefinition::Plan(p) => (BodyKind::Plan, &p.identity.query.query_id),
            };
            if let Some(key) = version(&self.owner, kind, row, limit)? {
                keys.push(key);
                eligible.push((self.priority.contains(query), definition));
            }
        }
        let bodies = self.index.lookup(&keys).await?;
        for ((priority, definition), (version, body)) in eligible.into_iter().zip(keys.into_iter().zip(bodies)) {
            let reason = self.index.why_missing(&version);
            if body.is_none() {
                self.index.defer(MissingBody { version, priority })?;
            }
            attach_body(definition, body, reason)?;
        }
        Ok(())
    }
}

fn attach_body(target: &mut StoredDefinition, body: Option<DefinitionBody>, reason: PayloadUnavailable) -> Result<()> {
    let pending = DefinitionPayload::Unavailable { reason };
    match (target, body) {
        (StoredDefinition::Query(q), Some(DefinitionBody::Query { sql, origin, monitoring_template_id })) => {
            q.sql = sql;
            q.origin = origin;
            q.monitoring_template_id = monitoring_template_id;
        }
        (StoredDefinition::Plan(p), Some(DefinitionBody::Plan(plan))) => p.plan = plan,
        (StoredDefinition::Query(q), None) => q.sql = pending,
        (StoredDefinition::Plan(p), None) => p.plan = pending,
        _ => return Err(malformed()),
    }
    Ok(())
}

fn version(owner: &NativeReadContext, kind: BodyKind, row: &NativeRow, limit: usize) -> Result<Option<BodyVersion>> {
    let Some(bytes) = optional_size(row)?.filter(|size| (1..=limit).contains(size)) else {
        return Ok(None);
    };
    if Payload::query_store_protection(row)?.is_some() {
        return Ok(None);
    }
    let source_bytes = u32::try_from(bytes).map_err(|_| malformed())?;
    let native_id = integer(row, "id")?.to_string();
    let scope = (&owner.target, &owner.partition, owner.database_writable, REDACTION_VERSION, kind);
    let (identity, digest) = match kind {
        BodyKind::Query => {
            let identity = capture_digest(&(
                scope,
                query_identity(row)?,
                integer(row, "query_text_id")?,
                row.str("engine_internal"),
                row.str("cloud_internal"),
            ))?;
            let digest = capture_digest(&(&identity, source_bytes))?;
            (identity, digest)
        }
        BodyKind::Plan => {
            let Some(plan) = plan_identity(row)? else { return Ok(None) };
            let identity =
                capture_digest(&(scope, plan, text(row, "engine_version")?, integer(row, "compatibility_level")?))?;
            let digest = plan_revision(row, &identity, source_bytes)?;
            (identity, digest)
        }
    };
    Ok(Some(BodyVersion { kind, native_id, identity, digest, source_bytes }))
}

// SQL Server can recompile an unchanged plan many times in one observation.
// The native hash describes its shape. For bounded XML use the full content
// digest, scoped to this identity. The raw digest never enters a capture.
fn plan_revision(row: &NativeRow, identity: &str, bytes: u32) -> Result<String> {
    let content = text(row, "plan_content_digest")?.to_ascii_lowercase();
    if !culprit_model::valid_digest(&content) {
        return Err(malformed());
    }
    capture_digest(&(identity, bytes, content))
}

/// A batch gets its own pressure and owner checks. Eviction or recompile is a miss,
/// never permission to attach the new text to an older reference.
pub async fn read_bodies(
    session: &mut impl SqlServerSession,
    host: &str,
    port: u16,
    request: &BodyRequest,
) -> Result<Vec<BodyRead>> {
    let kind = request.validate()?;
    let acquisition = super::super::acquire(session, host, port).await?;
    let owner = acquisition.owner()?;
    if !owner.follows_database_read(&request.owner) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut result = Vec::with_capacity(request.versions.len());
    for (index, versions) in request.statements().enumerate() {
        if index != 0 {
            acquisition.admit(session).await?;
        }
        let batch = read_statement(session, &owner, kind, versions).await?;
        result.extend(batch);
    }
    super::super::recheck_owner(session, &acquisition, host, port).await?;
    Ok(result)
}

async fn read_statement(
    session: &mut impl SqlServerSession,
    owner: &NativeReadContext,
    kind: BodyKind,
    versions: &[BodyVersion],
) -> Result<Vec<BodyRead>> {
    let ids = versions
        .iter()
        .map(|key| crate::query_store::identity::definition_id(&key.native_id))
        .collect::<Result<Vec<_>>>()?;
    let limit = versions.iter().map(|key| key.source_bytes).max().ok_or_else(malformed)? as usize;
    let native = match kind {
        BodyKind::Query => Kind::Query,
        BodyKind::Plan => Kind::Plan,
    };
    let rows =
        read_payload(session, &ids, native, PayloadRead::FollowUp(limit), None).await.map_err(ReadError::into_error)?;
    let grammar = session.engine().grammar();
    let mut result = Vec::with_capacity(rows.len());
    // Release each raw row as soon as its redacted body is ready.
    for (row, key) in rows.into_iter().zip(versions) {
        // Use the actual revision only within the originally admitted identity
        // and byte reservation. The next header read decides if it still applies.
        let current = version(owner, kind, &row, key.source_bytes as usize)?;
        let observed = match current.filter(|version| version.is_revision_of(key)) {
            Some(version) => redact(&row, &version, grammar)?.map(|body| ObservedBody { body, version }),
            None => None,
        };
        result.push(BodyRead { requested: key.clone(), observed });
    }
    Ok(result)
}

fn redact(row: &NativeRow, key: &BodyVersion, grammar: &GrammarProfile) -> Result<Option<DefinitionBody>> {
    let bytes = key.source_bytes as usize;
    let native = Payload::read_text(row, Some(bytes), bytes)?;
    let Ok(text) = &native else { return Ok(None) };
    Ok(Some(match key.kind {
        BodyKind::Query => {
            let provenance = crate::statement_origin::read_in(row, Some(text), grammar);
            DefinitionBody::Query {
                origin: provenance.origin,
                monitoring_template_id: provenance.template_id,
                sql: payload(native, TelemetryStream::QueryDefinitions, grammar),
            }
        }
        BodyKind::Plan => DefinitionBody::Plan(payload(native, TelemetryStream::PlanDefinitions, grammar)),
    }))
}
