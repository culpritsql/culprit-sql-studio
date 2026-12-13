//! A historical analysis can report the workload it actually recovered. Its source list
//! and missing capabilities never claim a current server read or current server metadata.
use culprit_model::{
    Capability, CollectorNote, MissingCapability, Result, ServerInfo, Source, SourceId, SourceOutcome, SourceState,
    coverage::sources::{QUERY_WAITS, WORKLOAD},
    identity::DatabaseIdentity,
    message,
    workload::Workload,
};

pub struct RetainedCoverage {
    pub server: ServerInfo,
    pub sources: Vec<SourceOutcome>,
    pub note: CollectorNote,
}

impl RetainedCoverage {
    pub fn for_analysis<P, C, V, W>(
        database: &DatabaseIdentity,
        workload: Option<&Workload<P, C, V, W>>,
        partial: bool,
        placeholders: &[&str],
        retained_plans: Option<Source>,
        required: impl IntoIterator<Item = Capability>,
    ) -> Result<Self> {
        let missing = message!("engine.collected_analysis.not_captured");
        let mut sources = placeholders
            .iter()
            .map(|id| {
                Ok(SourceOutcome {
                    source: SourceId::parse(id)?,
                    state: SourceState::Unavailable,
                    reason: Some(missing.clone().into()),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut capabilities = Vec::new();
        if let Some(workload) = workload {
            record(&mut sources, WORKLOAD, partial)?;
            if workload.queries.iter().any(|query| query.waits_coverage.is_some()) {
                let complete = workload.queries.iter().all(|query| {
                    query.waits_coverage.as_ref().is_some_and(|coverage| coverage.complete && coverage.is_valid())
                });
                record(&mut sources, QUERY_WAITS, !complete)?;
            }
            if workload.queries.iter().any(|query| query.plan.is_some()) {
                capabilities.push(Capability::QueryPlans);
                if let Some(source) = retained_plans {
                    record(&mut sources, source.name, true)?;
                }
            }
        }
        let server = ServerInfo {
            engine: database.engine.clone(),
            database: database.database.clone(),
            product: String::new(),
            version: String::new(),
            edition: None,
            cloud: None,
            platform: None,
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            missing: required
                .into_iter()
                .filter(|capability| !capabilities.contains(capability))
                .map(|capability| MissingCapability::new(capability, missing.clone()))
                .collect(),
            capabilities,
        };
        Ok(Self { server, sources, note: CollectorNote::recorded("collected-evidence", missing) })
    }
}

/// Preserve the owner's declared order when a placeholder becomes measured.
fn record(sources: &mut Vec<SourceOutcome>, id: &str, partial: bool) -> Result<()> {
    let state = if partial { SourceState::Partial } else { SourceState::Collected };
    let reason = partial.then(|| message!("engine.collected_analysis.partial_workload").into());
    if let Some(source) = sources.iter_mut().find(|source| source.source == id) {
        source.state = state;
        source.reason = reason;
    } else {
        sources.push(SourceOutcome { source: SourceId::parse(id)?, state, reason });
    }
    Ok(())
}
