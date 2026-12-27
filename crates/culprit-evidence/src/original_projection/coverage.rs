//! A historical analysis can report the workload it actually recovered. Its source list
//! and missing capabilities never claim a current server read or current server metadata.
use culprit_model::{
    Capability, CollectorNote, EngineId, LocalizedText, MissingCapability, Result, ServerInfo, SourceId, SourceOutcome,
    SourceState,
    coverage::sources::{QUERY_WAITS, WORKLOAD},
    message,
    workload::Workload,
};
use culprit_protocol::{saved_scan::OnlyLive, scan_sources::ScanSources};

pub struct RetainedCoverage {
    pub server: ServerInfo,
    pub sources: Vec<SourceOutcome>,
    pub note: CollectorNote,
}

impl RetainedCoverage {
    /// Replace the placeholder in declaration order. Coverage and its explanation
    /// come from the same observation, including when a native read was partial.
    pub fn record(sources: &mut Vec<SourceOutcome>, outcome: SourceOutcome) {
        if let Some(existing) =
            sources.iter_mut().find(|row| culprit_model::coverage::same_source(&row.source, &outcome.source))
        {
            existing.state = outcome.state;
            existing.reason = outcome.reason;
        } else {
            sources.push(outcome);
        }
    }

    /// What was said about a source by this capture or by one beside it. The others only have the placeholder that every
    /// historical analysis starts with.
    pub fn read(sources: &[SourceOutcome]) -> impl Iterator<Item = &SourceId> {
        let waits = |outcome: &&SourceOutcome| {
            outcome.state == SourceState::Unavailable
                && outcome
                    .reason
                    .as_ref()
                    .is_some_and(|reason| reason.message() == placeholder(outcome.source.as_str()))
        };
        sources.iter().filter(move |outcome| !waits(outcome)).map(|outcome| &outcome.source)
    }

    /// A role limitation remains visible even when the original settings are available for display.
    pub fn record_settings(
        sources: &mut [SourceOutcome],
        coverage: culprit_protocol::settings::RecordedConfigurationCoverage,
        empty: bool,
    ) -> Result<()> {
        use culprit_protocol::settings::RecordedConfigurationCoverage::{Complete, Partial, RecoveryLimited};
        let source = sources
            .iter_mut()
            .find(|row| row.source == culprit_model::coverage::sources::SETTINGS)
            .ok_or_else(|| culprit_model::locate_error!(super::invalid()))?;
        (source.state, source.reason) = match coverage {
            Complete if empty => (SourceState::Empty, None),
            Complete => (SourceState::Collected, None),
            RecoveryLimited => {
                (SourceState::Partial, Some(message!("engine.collected_analysis.recovery_settings").into()))
            }
            Partial => (SourceState::Partial, Some(message!("engine.collected_analysis.partial_settings").into())),
        };
        Ok(())
    }

    pub fn record_posture(sources: &mut Vec<SourceOutcome>) -> Result<()> {
        record_measurement(sources, culprit_model::posture::POSTURE_SOURCE, None)
    }

    /// Why a part of the measurements is missing. `known` is what the engine itself says about it.
    pub fn gap(partial: bool, known: Option<LocalizedText>) -> Option<LocalizedText> {
        partial.then(|| known.unwrap_or_else(|| message!("engine.collected_analysis.partial_workload").into()))
    }

    /// `name` is the name of the database, or of the server when the capture is about all of it. What the checks require
    /// has a reason if no capture ever brings it.
    pub fn for_analysis<P, C, V, W>(
        engine: EngineId,
        name: &str,
        workload: Option<&Workload<P, C, V, W>>,
        gap: Option<LocalizedText>,
        placeholders: &[&str],
        declared: &ScanSources,
        required: impl IntoIterator<Item = (Capability, Option<OnlyLive>)>,
    ) -> Result<Self> {
        let missing = not_captured();
        let mut sources = placeholders
            .iter()
            .map(|id| {
                Ok(SourceOutcome {
                    source: SourceId::parse(id)?,
                    state: SourceState::Unavailable,
                    reason: Some(placeholder(id).into()),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut capabilities = Vec::new();
        if let Some(workload) = workload {
            // The rows of the history came with the capture, whatever else it lacks.
            let has_plans = workload.queries.iter().any(|query| query.plan.is_some());
            capabilities.extend(declared.history_delivers(has_plans));
            record_measurement(&mut sources, WORKLOAD, gap)?;
            if workload.queries.iter().any(|query| query.waits_coverage.is_some()) {
                let complete = workload.queries.iter().all(|query| {
                    query.waits_coverage.as_ref().is_some_and(|coverage| coverage.complete && coverage.is_valid())
                });
                record_measurement(&mut sources, QUERY_WAITS, Self::gap(!complete, None))?;
            }
            if let Some(source) = declared.retained_plans.as_ref().filter(|_| has_plans) {
                record_measurement(&mut sources, source.name, Self::gap(true, None))?;
            }
        }
        let server = ServerInfo {
            engine,
            database: name.to_owned(),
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
                .filter(|(capability, _)| !capabilities.contains(capability))
                .map(|(capability, reason)| {
                    MissingCapability::new(capability, reason.map_or_else(|| missing.clone(), OnlyLive::message))
                })
                .collect(),
            capabilities,
        };
        Ok(Self { server, sources, note: CollectorNote::recorded("collected-evidence", missing) })
    }
}

/// What an analysis says of a source until a capture brings it.
fn placeholder(source: &str) -> culprit_model::i18n::Message {
    OnlyLive::of_source(source).map_or_else(not_captured, OnlyLive::message)
}

fn not_captured() -> culprit_model::i18n::Message {
    message!("engine.collected_analysis.not_captured")
}

fn record_measurement(sources: &mut Vec<SourceOutcome>, id: &str, reason: Option<LocalizedText>) -> Result<()> {
    let state = if reason.is_some() { SourceState::Partial } else { SourceState::Collected };
    RetainedCoverage::record(sources, SourceOutcome { source: SourceId::parse(id)?, state, reason });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{coverage::sources::TABLES, posture::AUDIT_TRAIL_SOURCE};
    use culprit_protocol::scan_sources::OptionalSources;

    const DECLARED: ScanSources = ScanSources {
        described: &[],
        archive: &[TABLES, AUDIT_TRAIL_SOURCE],
        others: &[],
        retained_plans: None,
        query_history: None,
        optional: OptionalSources {
            request_memory: &[],
            session_memory: &[],
            page_wait_targets: &[],
            task_space: &[],
            memory_failures: &[],
            native_failures: &[],
            shared_resources: &[],
        },
        in_app: &[],
    };

    #[test]
    fn one_saved_plan_makes_plans_available_and_a_partial_history_stays_partial() {
        let mut history: Workload<u8, (), (), ()> = serde_json::from_value(serde_json::json!({
            "source":"history","windowed":true,"total_time_ms":8.0,"total_executions":2.0,"query_count":1.0,
            "history_inputs":[],
            "queries":[{"id":"one","text":"SELECT 1","text_is_cut":false,
                        "executions":2.0,"total_time_ms":8.0,"mean_time_ms":4.0,"plans":[],"waits":[]}]
        }))
        .unwrap();
        let read = |history: &Workload<u8, (), (), ()>, gap| {
            RetainedCoverage::for_analysis(
                EngineId::from_static("example"),
                "shop",
                Some(history),
                gap,
                &[WORKLOAD],
                &DECLARED,
                [(Capability::QueryPlans, None)],
            )
            .unwrap()
        };
        let incomplete = read(&history, Some(not_captured().into()));
        assert!(!incomplete.server.capabilities.contains(&Capability::QueryPlans));
        assert_eq!(incomplete.sources[0].state, SourceState::Partial);
        assert!(RetainedCoverage::read(&incomplete.sources).map(SourceId::as_str).eq([WORKLOAD]));
        history.queries[0].plan = Some(1);
        let listed = read(&history, None);
        assert!(listed.server.capabilities.contains(&Capability::QueryPlans));
        assert_eq!(listed.sources[0].state, SourceState::Collected);
    }

    #[test]
    fn a_source_that_only_a_scan_reads_says_so_and_is_never_taken_for_read() {
        let engine = EngineId::from_static("example");
        let none = None::<&Workload<(), (), (), ()>>;
        let RetainedCoverage { mut sources, .. } =
            RetainedCoverage::for_analysis(engine, "shop", none, None, DECLARED.archive, &DECLARED, []).unwrap();
        let reasons: Vec<_> = sources.iter().map(|row| row.reason.clone().unwrap().message()).collect();
        assert_eq!(reasons, [not_captured(), OnlyLive::NoSavedAuditTrail.message()]);
        assert_eq!(RetainedCoverage::read(&sources).count(), 0);
        for name in DECLARED.archive {
            record_measurement(&mut sources, name, None).unwrap();
        }
        assert!(RetainedCoverage::read(&sources).map(SourceId::as_str).eq(DECLARED.archive.iter().copied()));
    }
}
