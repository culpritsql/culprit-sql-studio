//! Guarded PostgreSQL statement-counter points join same-owner SQL definitions by exact native entry identity.
//! Counter-only captures and unqualified scopes remain explicitly limited without inventing intervals or origins.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, Roster, catalogs, finish_retained_report, invalid,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::{WorkloadNative, telemetry::*};
use culprit_evidence::original_projection::{
    OriginalProjection, OriginalProjectionRecord,
    analysis::report_limitations,
    finding::StatementEvidence,
    statements::{CounterRoster, StatementRecord},
};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_model::locate_error;
use culprit_postgres_knowledge::synthesis::statement_counters::{
    CounterPoint, Definitions, Population, StatementWindows, project_population,
};
use culprit_protocol::{
    CollectionTarget, StatementCounterRead, StatementQueryMetrics, derived_diagnosis::DerivedFindingScope,
    query_definitions::QueryDefinition,
};

impl StatementRecord for TelemetryRecord {
    fn statement_read<'a>(
        source: &'a CollectionDescription,
        records: &[OriginalProjectionRecord<'a, ExportedRecord>],
        read_complete: bool,
    ) -> Result<StatementCounterRead<'a>> {
        let points = records.iter().map(|row| row.row().record.operational()?.statement_point());
        StatementCounterSnapshot::retained_read(source, points, read_complete)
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
    primary: &'a dyn OriginalProjection<NativeProjection>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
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
    culprit_checks::views::statement_work::validate_measurements(primary_snapshot)?;
    let complete = primary_snapshot.read_complete() && primary_snapshot.coverage().complete_scope;
    let counter_only =
        StatementQueryMetrics::counter_only_limits(counters.rows().iter().map(|row| row.sample), complete)?;

    let CollectionTarget::Database(database) = &primary.source().target else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some(point) = guarded_point(&counters) else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some(selected) = counters.definitions::<NativeRange>(originals)? else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let definitions = Definitions::from_entries(selected.entries())?;
    let windows = select_windows(&counters, point, &definitions, originals)?;
    let Population { workload, limitations: observations, partial, evidence } =
        project_population(point, &definitions, windows, |identity| counters.entry_id(identity))?;
    let query_evidence = selected.bind(evidence)?;
    let workload = WorkloadNative::default().join(workload)?;
    let analysis_key = primary.original().key()?;
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs,
    };
    let mut snapshot = super::snapshot(primary, database.clone(), workload, partial, &policy, engine)?;
    catalogs.apply(&mut snapshot);
    let mut limitations = report_limitations(&DerivedFindingScope::StatementCounters, catalogs.settings_complete());
    limitations.extend(observations);
    let report =
        finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);

    Ok(StatementCounterOutcome::Evaluated(Box::new(EvaluatedStatementCounters { report, limitations, query_evidence })))
}

fn guarded_point<'a>(counters: &'a CounterRoster<'_, TelemetryRecord>) -> Option<CounterPoint<'a>> {
    CounterPoint::guarded(counters.qualified_acquisition()?, counters.rows())
}

fn select_windows<'a>(
    primary: &CounterRoster<'a, TelemetryRecord>,
    point: CounterPoint<'_>,
    definitions: &Definitions<'_>,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
) -> Result<StatementWindows> {
    let Some(middle) = primary.preceding::<NativeRange>(originals)? else {
        return Ok(StatementWindows::default());
    };
    let Some(middle_point) = guarded_point(&middle) else {
        return Ok(StatementWindows::default());
    };
    let Some(current) = middle_point.interval_until(point, definitions, |position| middle.reference(position))? else {
        return Ok(StatementWindows::default());
    };
    StatementWindows::from_current(current, || {
        let Some(earlier) = middle.preceding::<NativeRange>(originals)? else {
            return Ok(None);
        };
        let Some(earlier_point) = guarded_point(&earlier) else {
            return Ok(None);
        };
        earlier_point.interval_until(middle_point, definitions, |position| earlier.reference(position))
    })
}
