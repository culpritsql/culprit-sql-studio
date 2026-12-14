//! Guarded PostgreSQL statement-counter points join same-owner SQL definitions by exact native entry identity.
//! Counter-only captures and unqualified scopes remain explicitly limited without inventing intervals or origins.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, Roster, catalogs, finish_retained_report, invalid,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::{WorkloadNative, telemetry::*};
use culprit_evidence::original_projection::{
    OriginalProjectionRecord,
    analysis::report_limitations,
    finding::StatementEvidence,
    statements::{CounterRoster, StatementRecord},
};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_model::locate_error;
use culprit_postgres_knowledge::synthesis::statement_counters::{CounterPoint, Population};
use culprit_protocol::{
    CollectionTarget, StatementCounterRead, derived_diagnosis::DerivedFindingScope, query_definitions::QueryDefinition,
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

    let CollectionTarget::Database(database) = &primary.source().target else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some(point) = guarded_point(&counters) else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some(selected) = counters.definitions::<NativeRange>(originals)? else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Population { workload, limitations: observations, partial, evidence } = point.project(
        selected.entries(),
        selected.earlier().and_then(guarded_point),
        || Ok(selected.open_baseline::<NativeRange>()?.and_then(guarded_point)),
        |identity| counters.entry_id(identity),
    )?;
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
    CounterPoint::guarded(&counters.read().coverage().source, counters.qualified_acquisition()?, counters.rows())
}
