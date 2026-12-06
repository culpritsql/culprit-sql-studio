//! Completed cache statistics identify a statement incarnation, never a current request or spilling operator.
use std::collections::BTreeMap;

use culprit_model::{
    Error, Metric, ResetMarker, Result, SourceOutcome, SourceState, StateSourceCoverage,
    error_detail::DeliveryProblem,
    format,
    i18n::LocalizedText,
    key, locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    t, valid_digest,
    workload::StatementOrigin,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{CachedRuntimeMetric, CachedStatementContext, CachedStatementIdentity, CachedStatementRuntime};
use crate::plan_cache::definitions::MssqlCachedPayload;

const STATEMENT_PREVIEW_CHARACTERS: usize = 512;

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompletedSpillReport {
    pub context: NativeReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub definition_context: Option<NativeReadContext>,
    pub definition_sources: Vec<SourceOutcome>,
    pub definition_read_complete: Option<bool>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CompletedSpillEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompletedSpillEntry {
    pub observation: CompletedSpillReference,
    pub identity: CachedStatementIdentity,
    pub database_id: u32,
    pub origin: StatementOrigin,
    pub reset: ResetMarker,
    pub monitoring_template_id: Option<String>,
    pub state: CompletedSpillState,
    pub statement_binding: CompletedSpillStatementBinding,
    pub definition: Option<CompletedSpillReference>,
    /// Bounded redacted presentation only. The receipt identifies the original full payload in its own context.
    pub statement_preview: Option<String>,
    /// Presentation truncation of a complete authenticated native body, never warehouse preview completeness.
    pub statement_preview_truncated: bool,
    pub statement_unavailable: Option<PayloadUnavailable>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillState {
    RecordedSpills,
    NoRecordedSpills,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillStatementBinding {
    NotRequested,
    Matched,
    DefinitionNotObserved,
    SourceUnverified,
    SourceChanged,
}

/// A native read position never pretends to be a sealed outbox/archive receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompletedSpillReference {
    NativeRead { read_key: String, observation_key: String },
    Captured { reference: Box<DiagnosticEvidenceRef> },
}

impl CompletedSpillReference {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::NativeRead { read_key, observation_key } => valid_digest(read_key) && valid_digest(observation_key),
            Self::Captured { reference } => reference.is_valid(),
        }
    }

    pub fn captured(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::Captured { reference } => Some(reference),
            Self::NativeRead { .. } => None,
        }
    }

    pub fn position_key(&self) -> &str {
        match self {
            Self::NativeRead { observation_key, .. } => observation_key,
            Self::Captured { reference } => &reference.record_id,
        }
    }
}

pub struct CompletedSpillRuntimeRow<'a> {
    pub reference: &'a CompletedSpillReference,
    pub sample: &'a CachedStatementRuntime,
}

pub struct CompletedSpillDefinitionRow<'a> {
    pub context: &'a CachedStatementContext,
    pub statement: &'a MssqlCachedPayload,
    pub reference: &'a CompletedSpillReference,
}

pub struct CompletedSpillRenderInput<'a> {
    pub context: NativeReadContext,
    pub rows: &'a [CompletedSpillRuntimeRow<'a>],
    pub sources: &'a [SourceOutcome],
    pub read_complete: bool,
    pub native_rows: u32,
    pub definition_context: Option<NativeReadContext>,
    pub definitions: &'a [CompletedSpillDefinitionRow<'a>],
    pub definition_sources: &'a [SourceOutcome],
    pub definition_read_complete: Option<bool>,
}

type DefinitionIndex<'a> = BTreeMap<(u32, String), (&'a MssqlCachedPayload, &'a CompletedSpillReference)>;

struct Binding {
    state: CompletedSpillStatementBinding,
    reference: Option<CompletedSpillReference>,
    preview: Option<String>,
    truncated: bool,
    unavailable: Option<PayloadUnavailable>,
}

impl Binding {
    fn unavailable(state: CompletedSpillStatementBinding) -> Self {
        Self { state, reference: None, preview: None, truncated: false, unavailable: None }
    }
}

pub fn render(input: CompletedSpillRenderInput<'_>) -> Result<CompletedSpillReport> {
    let mut index: DefinitionIndex<'_> = BTreeMap::new();
    for row in input.definitions {
        let key = (row.context.database_id, row.context.identity.key().map_err(|_| locate_error!(invalid()))?);
        if index.insert(key, (row.statement, row.reference)).is_some() {
            return Err(locate_error!(invalid()));
        }
    }
    let mut entries = Vec::with_capacity(input.rows.len());
    for row in input.rows {
        let sample = row.sample;
        let pages = sample.counters.get(&CachedRuntimeMetric::SpilledPages);
        let state = match pages {
            None => CompletedSpillState::Unavailable,
            Some(pages)
                if [&pages.total, &pages.last, &pages.minimum, &pages.maximum]
                    .into_iter()
                    .any(|value| value.parse::<u64>().is_ok_and(|value| value > 0)) =>
            {
                CompletedSpillState::RecordedSpills
            }
            Some(_) => CompletedSpillState::NoRecordedSpills,
        };
        let bound = bind(&input.context, input.definition_context.as_ref(), &index, sample)?;
        let mut metrics = Vec::new();
        if let Some(pages) = pages {
            for (label, value) in [
                (key!("view.completed_spills.metric.total"), &pages.total),
                (key!("view.completed_spills.metric.last"), &pages.last),
                (key!("view.completed_spills.metric.minimum"), &pages.minimum),
                (key!("view.completed_spills.metric.maximum"), &pages.maximum),
            ] {
                metrics.push(Metric::said_text(label, format::digits(value.clone())));
            }
        }
        if let Some(count) = &sample.executions {
            metrics.push(Metric::said_text(
                key!("view.completed_spills.metric.executions"),
                format::digits(count.clone()),
            ));
        }
        if let Some(at) = &sample.last_execution_without_offset {
            metrics.push(Metric::said_text(key!("view.completed_spills.metric.last_start"), at.clone()));
        }
        let (title, explanation) = match state {
            CompletedSpillState::RecordedSpills => {
                (t!("view.completed_spills.entry.recorded"), t!("view.completed_spills.entry.recorded_detail"))
            }
            CompletedSpillState::NoRecordedSpills => {
                (t!("view.completed_spills.entry.zero"), t!("view.completed_spills.entry.zero_detail"))
            }
            CompletedSpillState::Unavailable => {
                (t!("view.completed_spills.entry.unavailable"), t!("view.completed_spills.entry.unavailable_detail"))
            }
        };
        let origin = match sample.context.origin {
            StatementOrigin::CulpritMonitoring | StatementOrigin::Culprit => t!("view.completed_spills.origin.culprit"),
            StatementOrigin::Application => t!("view.completed_spills.origin.application"),
            StatementOrigin::EngineInternal => t!("view.completed_spills.origin.internal"),
            StatementOrigin::Unknown => t!("view.completed_spills.origin.unknown"),
        };
        entries.push(CompletedSpillEntry {
            observation: row.reference.clone(),
            identity: sample.context.identity.clone(),
            database_id: sample.context.database_id,
            origin: sample.context.origin,
            reset: sample.reset.clone(),
            monitoring_template_id: sample.context.monitoring_template_id.clone(),
            state,
            statement_binding: bound.state,
            definition: bound.reference,
            statement_preview: bound.preview,
            statement_preview_truncated: bound.truncated,
            statement_unavailable: bound.unavailable,
            title,
            explanation: format!("{explanation} {origin} {}", binding_explanation(bound.state)),
            metrics,
            investigation: t!("view.completed_spills.investigate"),
            verify: t!("view.completed_spills.verify"),
        });
    }
    entries.sort_by(|left, right| left.observation.position_key().cmp(right.observation.position_key()));
    let mut limitations = vec![
        t!("view.completed_spills.limit.population"),
        t!("view.completed_spills.limit.cause"),
        t!("view.completed_spills.limit.clock"),
        t!("view.completed_spills.limit.competing"),
    ];
    if input.context.database_writable.is_none()
        || input.definition_context.as_ref().is_some_and(|context| context.database_writable.is_none())
    {
        limitations.push(t!("view.completed_spills.limit.role"));
    }
    if !input.read_complete
        || input.sources.iter().any(|source| !matches!(source.state, SourceState::Collected | SourceState::Empty))
        || input.definition_read_complete.is_some_and(|complete| {
            !complete
                || input
                    .definition_sources
                    .iter()
                    .any(|source| !matches!(source.state, SourceState::Collected | SourceState::Empty))
        })
    {
        limitations.push(t!("view.completed_spills.limit.partial"));
    }
    Ok(CompletedSpillReport {
        context: input.context,
        sources: input.sources.to_vec(),
        read_complete: input.read_complete,
        native_rows: input.native_rows,
        observed_rows: input.rows.len().try_into().map_err(|_| locate_error!(invalid()))?,
        definition_context: input.definition_context,
        definition_sources: input.definition_sources.to_vec(),
        definition_read_complete: input.definition_read_complete,
        title: t!("view.completed_spills.title"),
        summary: if entries.is_empty() {
            t!("view.completed_spills.summary.missing")
        } else {
            t!("view.completed_spills.summary.observed", count = format::digits(entries.len().to_string()))
        },
        limitations,
        entries,
    })
}

pub fn native_source_outcomes(
    sources: &[StateSourceCoverage],
    counts: &BTreeMap<&str, usize>,
    read_complete: bool,
) -> Result<Vec<SourceOutcome>> {
    sources
        .iter()
        .map(|source| {
            let count = counts.get(source.source.as_str()).copied().unwrap_or(0);
            let missing = !read_complete || count != source.records as usize;
            Ok(SourceOutcome {
                source: source.source_id()?,
                state: if missing
                    && matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
                {
                    SourceState::Partial
                } else {
                    source.state
                },
                reason: (missing.then(|| t!("view.completed_spills.limit.partial"))).map(LocalizedText::raw),
            })
        })
        .collect()
}

pub fn append_namespace_limitation(limitations: &mut Vec<String>) {
    limitations.push(t!("view.observations.limit.namespace"));
}

fn bind(
    runtime: &NativeReadContext,
    definitions: Option<&NativeReadContext>,
    index: &DefinitionIndex<'_>,
    sample: &CachedStatementRuntime,
) -> Result<Binding> {
    let Some(definitions) = definitions else {
        return Ok(Binding::unavailable(CompletedSpillStatementBinding::NotRequested));
    };
    if runtime.target.telemetry_id().map_err(|_| locate_error!(invalid()))?
        != definitions.target.telemetry_id().map_err(|_| locate_error!(invalid()))?
        || (runtime.has_qualified_local_owner()
            && definitions.has_qualified_local_owner()
            && runtime.partition != definitions.partition)
        || matches!((runtime.database_writable, definitions.database_writable), (Some(left), Some(right)) if left != right)
    {
        return Ok(Binding::unavailable(CompletedSpillStatementBinding::SourceChanged));
    }
    if !runtime.has_qualified_local_owner()
        || !definitions.has_qualified_local_owner()
        || runtime.partition != definitions.partition
        || runtime.database_writable != definitions.database_writable
    {
        return Ok(Binding::unavailable(CompletedSpillStatementBinding::SourceUnverified));
    }
    if !sample.measured() || !sample.context.identity.has_sql_handle() {
        return Ok(Binding::unavailable(CompletedSpillStatementBinding::SourceUnverified));
    }
    let key = (sample.context.database_id, sample.context.identity.key().map_err(|_| locate_error!(invalid()))?);
    let Some((definition, reference)) = index.get(&key) else {
        return Ok(Binding::unavailable(CompletedSpillStatementBinding::DefinitionNotObserved));
    };
    let (preview, truncated, unavailable) = match &definition.payload {
        DefinitionPayload::Available { text, .. } => (
            Some(text.chars().take(STATEMENT_PREVIEW_CHARACTERS).collect()),
            text.chars().count() > STATEMENT_PREVIEW_CHARACTERS,
            None,
        ),
        DefinitionPayload::Unavailable { reason } => (None, false, Some(*reason)),
    };
    Ok(Binding {
        state: CompletedSpillStatementBinding::Matched,
        reference: Some((*reference).clone()),
        preview,
        truncated,
        unavailable,
    })
}

fn binding_explanation(state: CompletedSpillStatementBinding) -> String {
    match state {
        CompletedSpillStatementBinding::NotRequested => t!("view.completed_spills.binding.not_requested"),
        CompletedSpillStatementBinding::Matched => t!("view.completed_spills.binding.matched"),
        CompletedSpillStatementBinding::DefinitionNotObserved => t!("view.completed_spills.binding.not_observed"),
        CompletedSpillStatementBinding::SourceUnverified => t!("view.completed_spills.binding.unverified"),
        CompletedSpillStatementBinding::SourceChanged => t!("view.completed_spills.binding.changed"),
    }
}

pub fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_cache::runtime::CachedCounterDistribution;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceId};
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
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        }
    }

    #[test]
    fn classifies_recorded_zero_and_unavailable_spills() {
        let ctx = context();
        let make = |spills: Option<&str>| CachedStatementRuntime {
            context: CachedStatementContext {
                database_id: 5,
                identity: CachedStatementIdentity {
                    plan_handle: "0x01".into(),
                    sql_handle: "0x02".into(),
                    statement_start_bytes: 0,
                    statement_end_bytes: 10,
                    created_without_offset: "2026-01-01T00:00:00".into(),
                    plan_generation: "1".into(),
                },
                query_hash: None,
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                source_text_bytes: None,
                source_text_complete: false,
            },
            query_plan_hash: None,
            reset: ResetMarker::Unknown,
            executions: Some("4".into()),
            last_execution_without_offset: None,
            counters: spills
                .map(|max| {
                    BTreeMap::from([(
                        CachedRuntimeMetric::SpilledPages,
                        CachedCounterDistribution {
                            total: max.into(),
                            last: max.into(),
                            minimum: "0".into(),
                            maximum: max.into(),
                        },
                    )])
                })
                .unwrap_or_default(),
        };
        let reference =
            CompletedSpillReference::NativeRead { read_key: "a".repeat(64), observation_key: "b".repeat(64) };
        let sources = [SourceOutcome {
            source: SourceId::parse("cached-runtime").unwrap(),
            state: SourceState::Collected,
            reason: None,
        }];

        let recorded = make(Some("12"));
        let report = render(CompletedSpillRenderInput {
            context: ctx.clone(),
            rows: &[CompletedSpillRuntimeRow { reference: &reference, sample: &recorded }],
            sources: &sources,
            read_complete: true,
            native_rows: 1,
            definition_context: None,
            definitions: &[],
            definition_sources: &[],
            definition_read_complete: None,
        })
        .unwrap();
        assert_eq!(report.entries[0].state, CompletedSpillState::RecordedSpills);
        assert_eq!(report.entries[0].statement_binding, CompletedSpillStatementBinding::NotRequested);

        let zero = make(Some("0"));
        let zero_report = render(CompletedSpillRenderInput {
            context: ctx.clone(),
            rows: &[CompletedSpillRuntimeRow { reference: &reference, sample: &zero }],
            sources: &sources,
            read_complete: true,
            native_rows: 1,
            definition_context: None,
            definitions: &[],
            definition_sources: &[],
            definition_read_complete: None,
        })
        .unwrap();
        assert_eq!(zero_report.entries[0].state, CompletedSpillState::NoRecordedSpills);

        let unavailable = make(None);
        let unavail_report = render(CompletedSpillRenderInput {
            context: ctx,
            rows: &[CompletedSpillRuntimeRow { reference: &reference, sample: &unavailable }],
            sources: &sources,
            read_complete: true,
            native_rows: 1,
            definition_context: None,
            definitions: &[],
            definition_sources: &[],
            definition_read_complete: None,
        })
        .unwrap();
        assert_eq!(unavail_report.entries[0].state, CompletedSpillState::Unavailable);
    }
}
