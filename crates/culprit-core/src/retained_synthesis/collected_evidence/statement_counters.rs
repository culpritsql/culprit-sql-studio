//! Guarded statement-counter points join same-owner SQL definitions by exact native entry identity.
//! Counter-only captures and unqualified scopes remain explicitly limited without inventing intervals or origins.

mod kept_plans;

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, Roster, catalogs, finish_retained_report, invalid,
};
use crate::engines::{RetainedStatements, statement_report};
use crate::evidence::{NativeProjection, NativeRange};
use crate::telemetry::*;
use culprit_check_kit::Contributions;
use culprit_evidence::original_projection::{
    OriginalProjectionRecord,
    analysis::report_limitations,
    finding::StatementEvidence,
    statements::{CounterRoster, StatementRecord},
};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_model::{NativeQueryIdentity, ledger::EarlierPages, locate_error};
use culprit_protocol::{
    AnalyzedHour, RecordedText, StatementCounterRead,
    derived_diagnosis::DerivedFindingScope,
    query_definitions::{NativeRetainedPlan, QueryDefinition},
};

impl StatementRecord for TelemetryRecord {
    fn statement_read<'a>(
        source: &'a CollectionDescription,
        records: &[OriginalProjectionRecord<'a, ExportedRecord>],
        read_complete: bool,
    ) -> Result<StatementCounterRead<'a>> {
        let observations = records.iter().map(|row| row.row().record.operational());
        SourceObservation::statement_counter_read(source, observations, read_complete)
    }

    fn statement_definition(&self) -> Option<&QueryDefinition> {
        let Self::ObjectDefinition(record) = self else { return None };
        let ObjectDefinitionFact::Statement(definition) = &record.fact else { return None };
        Some(definition)
    }

    fn retained_plan(&self) -> Option<&NativeRetainedPlan> {
        let Self::ObjectDefinition(record) = self else { return None };
        let ObjectDefinitionFact::RetainedPlan(plan) = &record.fact else { return None };
        Some(plan)
    }
}

pub enum StatementCounterOutcome {
    CounterOnly { limitations: Vec<CollectedAnalysisLimit> },
    Evaluated(Box<EvaluatedStatementCounters>),
}

pub struct EvaluatedStatementCounters {
    pub report: crate::Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub query_evidence: StatementEvidence,
    pub hour: Option<AnalyzedHour>,
}

/// `earlier` has the hours that this one is compared with.
pub fn analyze_statement_counters_in<'a>(
    primary: &'a NativeProjection<'a>,
    originals: &[&'a NativeProjection<'a>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    earlier: Option<&EarlierPages>,
    roster: &Roster,
) -> Result<StatementCounterOutcome> {
    let counters = CounterRoster::open::<NativeRange>(primary)?;
    let primary_snapshot = counters.read();
    catalogs.require_primary(primary)?;
    for original in originals {
        roster.require(&original.source().target.engine())?;
    }
    let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
    let context = primary_snapshot.context().ok_or_else(|| locate_error!(invalid()))?;
    culprit_model::engine_access::EngineAccess::admitted(engine.owner()).require_owner(context.target.engine())?;
    let counter_only = counters.counter_only_limits()?;

    if primary.source().target.database().is_none() {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    }
    let report = statement_report(&engine.owner().id());
    let rank = super::ranking(pipeline, engine);
    let projected = report.map(|report| report.project_retained(&counters, originals, &rank)).transpose()?;
    let Some(projected) = projected.flatten() else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let RetainedStatements {
        mut workload,
        mut ranked,
        without_text,
        limitations: mut observed,
        gap,
        mut query_evidence,
    } = projected;
    if let (Some(kept), Some(workload)) = (report.and_then(|report| report.kept_plans()), &mut workload) {
        let plans = kept_plans::Attached { kept, counters: &counters, originals, engine };
        plans.attach(workload, &mut query_evidence, &mut observed)?;
    }
    let ranked = super::ranked_of(workload.as_mut(), ranked.as_mut());
    let mut hour = match primary.source().counted_history() {
        Some(history) => super::hour_of(primary, &history.population, (ranked, without_text.as_ref()), earlier)?,
        None => None,
    };
    if let Some(recorded) = hour.as_mut().and_then(|hour| hour.recorded.as_mut()) {
        let queries = recorded.heavy.iter().flat_map(|heavy| &heavy.queries);
        let text = |query: &NativeQueryIdentity| {
            Some(RecordedText { query: query.clone(), row: query_evidence.definition(query)?.clone() })
        };
        recorded.texts = queries.filter_map(text).collect();
    }
    let analysis_key = primary.original().key()?;
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs,
        earlier,
    };
    let target = &primary.source().target;
    let mut snapshot = super::snapshot(primary, target, workload, gap, &policy, engine)?;
    catalogs.apply(&mut snapshot);
    let mut limitations = report_limitations(&DerivedFindingScope::StatementCounters, catalogs.settings_complete());
    limitations.extend(observed);
    let captured = Some(super::captured(primary.source(), &snapshot, catalogs, None));
    let contributions = Contributions { captured, ..Contributions::default() };
    let report = engine.run_with_contributions(pipeline, snapshot, &contributions)?;
    let report = finish_retained_report(report, AnalysisOrigin::RetainedInput, &mut limitations);

    Ok(StatementCounterOutcome::Evaluated(Box::new(EvaluatedStatementCounters {
        report,
        limitations,
        query_evidence,
        hour,
    })))
}
