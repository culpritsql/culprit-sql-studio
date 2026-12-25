//! Guarded statement-counter points join same-owner SQL definitions by exact native entry identity.
//! Counter-only captures and unqualified scopes remain explicitly limited without inventing intervals or origins.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, Roster, catalogs, finish_retained_report, invalid,
};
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
use culprit_model::locate_error;
use culprit_protocol::{
    StatementCounterRead, derived_diagnosis::DerivedFindingScope, query_definitions::QueryDefinition,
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
}

pub enum StatementCounterOutcome {
    CounterOnly { limitations: Vec<CollectedAnalysisLimit> },
    Evaluated(Box<EvaluatedStatementCounters>),
}

pub struct EvaluatedStatementCounters {
    pub report: crate::Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub query_evidence: StatementEvidence,
}

pub fn analyze_statement_counters_in<'a>(
    primary: &'a NativeProjection<'a>,
    originals: &[&'a NativeProjection<'a>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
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
    let statements = crate::native_spec(engine.owner()).statements();
    let Some(projected) = statements.project_retained(&counters, originals, &super::ranking(pipeline, engine))? else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let analysis_key = primary.original().key()?;
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs,
        earlier: None,
    };
    let target = &primary.source().target;
    let mut snapshot = super::snapshot(primary, target, projected.workload, projected.partial, &policy, engine)?;
    catalogs.apply(&mut snapshot);
    let mut limitations = report_limitations(&DerivedFindingScope::StatementCounters, catalogs.settings_complete());
    limitations.extend(projected.limitations);
    let captured = Some(super::captured(primary.source(), &snapshot, catalogs));
    let contributions = Contributions { captured, ..Contributions::default() };
    let report = engine.run_with_contributions(pipeline, snapshot, &contributions)?;
    let report = finish_retained_report(report, AnalysisOrigin::RetainedInput, &mut limitations);

    Ok(StatementCounterOutcome::Evaluated(Box::new(EvaluatedStatementCounters {
        report,
        limitations,
        query_evidence: projected.query_evidence,
    })))
}
