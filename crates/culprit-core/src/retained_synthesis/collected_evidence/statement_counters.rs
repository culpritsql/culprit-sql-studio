//! Guarded PostgreSQL statement-counter points join same-owner SQL definitions by exact native entry identity.
//! Counter-only captures and unqualified scopes remain explicitly limited without inventing intervals or origins.
use super::{
    AnalysisOrigin, AnalysisPolicy, CollectedAnalysisLimit, CollectedAnalysisLimitation, Result, RetainedAccess,
    Roster, catalogs, finish_retained_report, invalid,
};
use crate::evidence::NativeProjection;
use crate::{WorkloadNative, locate_error, telemetry::*};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_postgres_knowledge::synthesis::statement_counters::{
    Companion, CompanionSelection, CounterPoint, CounterRow, Definition, Definitions, Population, QueryEvidence,
    StatementWindows, project_population,
};
use std::collections::{BTreeMap, BTreeSet};

pub enum StatementCounterOutcome {
    CounterOnly { limitations: Vec<CollectedAnalysisLimit> },
    Evaluated(Box<EvaluatedStatementCounters>),
}

pub struct EvaluatedStatementCounters {
    pub report: crate::Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub query_evidence: BTreeMap<String, StatementFindingEvidence>,
}

#[derive(Clone)]
pub struct StatementFindingEvidence {
    pub identity: NativeQueryIdentity,
    pub definition_ref: DiagnosticEvidenceRef,
    pub sql: DefinitionPayload,
    pub inputs: Vec<DiagnosticEvidenceRef>,
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_statement_counters(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
) -> Result<StatementCounterOutcome> {
    analyze_statement_counters_in(primary, originals, pipeline, catalogs, &culprit_portable_roster::builtin_roster())
}

pub fn analyze_statement_counters_in(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
) -> Result<StatementCounterOutcome> {
    let (primary_snapshot, primary_rows) = counter_snapshot(primary)?;
    catalogs.require_primary(primary)?;
    for original in originals {
        roster.require(&original.source().target.engine())?;
    }
    let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
    culprit_core::analysis::statement_work::explain_in(
        &primary_snapshot,
        primary.is_read_complete(),
        crate::EngineAccess::admitted(engine.owner()),
    )?;
    let counter_only = counter_only_limitations(&primary_snapshot, primary.is_read_complete())?;

    let CollectionTarget::Database(database) = &primary.source().target else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some(primary_ctx) = primary.source().observation.snapshot_acquisition_context() else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    if !primary.is_read_complete() || !primary_snapshot.coverage.complete_scope {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    }
    let Some(point) = CounterPoint::guarded(primary_ctx, &primary_rows) else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let Some((defs, definitions)) = select_definitions(primary, primary_ctx, originals)? else {
        return Ok(StatementCounterOutcome::CounterOnly { limitations: counter_only });
    };
    let windows = select_windows(primary, point, &definitions, originals)?;
    let Population { workload, mut limitations, partial, evidence } =
        project_population(point, &definitions, windows, |identity| {
            primary.source().scoped_id("collected-statement-entry-v1", identity)
        })?;
    let query_evidence = bind_evidence(primary, defs, evidence)?;
    let workload = WorkloadNative::default().join(workload)?;
    let analysis_key = primary.original().key()?;
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: crate::AnalysisOrigin::RetainedInput,
        catalogs,
    };
    let mut snapshot = super::snapshot(primary, database.clone(), workload, partial, &policy, engine)?;
    catalogs.apply(&mut snapshot);
    if catalogs.settings_complete() {
        limitations.retain(|limitation| limitation.reason != CollectedAnalysisLimit::MissingSettings);
    }
    let report =
        finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);

    Ok(StatementCounterOutcome::Evaluated(Box::new(EvaluatedStatementCounters { report, limitations, query_evidence })))
}

fn counter_snapshot(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<(StatementCounterSnapshot, Vec<CounterRow<'_>>)> {
    if !original
        .source()
        .observation
        .snapshot()
        .is_some_and(|header| header.dataset == SnapshotDataset::StatementCounters)
        || !original.original().is_valid()
    {
        return Err(locate_error!(invalid()));
    }
    let mut observations = Vec::with_capacity(original.records().len());
    let mut rows = Vec::with_capacity(original.records().len());
    for (position, row) in original.records().iter().enumerate() {
        let exported = row.row();
        let TelemetryRecord::Operational(observation) = &exported.record else { return Err(locate_error!(invalid())) };
        let crate::ObservationBody::StatementCounters(sample) = &observation.body else {
            return Err(locate_error!(invalid()));
        };
        observations.push(observation.clone());
        rows.push(CounterRow { position, record_id: exported.record_id.clone(), sample });
    }
    let snapshot = StatementCounterSnapshot::from_source(original.source(), observations)?;
    if !snapshot.is_valid_read(original.is_read_complete()) {
        return Err(locate_error!(invalid()));
    }
    Ok((snapshot, rows))
}

fn counter_only_limitations(
    snapshot: &StatementCounterSnapshot,
    read_complete: bool,
) -> Result<Vec<CollectedAnalysisLimit>> {
    let mut limitations = vec![
        CollectedAnalysisLimit::MissingQueryDefinition,
        CollectedAnalysisLimit::UnknownStatementOrigin,
        CollectedAnalysisLimit::RuntimeDenominatorUnavailable,
        CollectedAnalysisLimit::ExecutionPopulationUnknown,
    ];
    if !read_complete || !snapshot.coverage.complete_scope {
        limitations.push(CollectedAnalysisLimit::RuntimeBounds);
    }
    for row in &snapshot.observations {
        let crate::ObservationBody::StatementCounters(sample) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        if StatementQueryMetrics::from_sample(sample)?.is_none() {
            let reason = StatementQueryMetrics::unavailable_reason(sample);
            if !limitations.contains(&reason) {
                limitations.push(reason);
            }
        }
    }
    Ok(limitations)
}

fn companion<'a>(
    primary: &dyn OriginalProjection<NativeProjection>,
    context: &NativeReadContext,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    kind: Companion,
) -> Result<Option<&'a dyn OriginalProjection<NativeProjection>>> {
    let dataset = match kind {
        Companion::Definitions => SnapshotDataset::StatementDefinitions,
        Companion::PrecedingCounters => SnapshotDataset::StatementCounters,
    };
    let mut candidates = CompanionSelection::new(context, kind)?;
    for (position, &candidate) in originals.iter().enumerate().skip(1) {
        let source = candidate.source();
        if candidate.capture() == primary.capture()
            || source.target != primary.source().target
            || source.partition != primary.source().partition
            || !source.partition_is_consistent()
            || kind == Companion::PrecedingCounters && source.source != primary.source().source
            || !candidate.is_read_complete()
        {
            continue;
        }
        let Some(header) = source.observation.snapshot() else {
            continue;
        };
        if header.dataset != dataset || header.sources.len() != 1 || !header.sources[0].complete_scope {
            continue;
        }
        let Some(ctx) = source.observation.snapshot_acquisition_context() else {
            continue;
        };
        candidates.offer(position, ctx)?;
    }
    Ok(candidates.selected().map(|position| originals[position]))
}

fn select_definitions<'a>(
    primary: &dyn OriginalProjection<NativeProjection>,
    primary_ctx: &NativeReadContext,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
) -> Result<Option<(&'a dyn OriginalProjection<NativeProjection>, Definitions<'a>)>> {
    let Some(selected) = companion(primary, primary_ctx, originals, Companion::Definitions)? else {
        return Ok(None);
    };
    let mut definitions = Definitions::default();
    for (position, row) in selected.records().iter().enumerate() {
        let TelemetryRecord::ObjectDefinition(record) = &row.row().record else { return Err(locate_error!(invalid())) };
        let ObjectDefinitionFact::Statement(definition) = &record.fact else { return Err(locate_error!(invalid())) };
        if !definition.is_valid() || definition.id != definition.identity.definition_id(selected.source())? {
            return Err(locate_error!(invalid()));
        }
        definitions.record(Definition {
            position,
            identity: &definition.identity,
            origin: definition.origin,
            sql: &definition.sql,
        })?;
    }
    Ok(Some((selected, definitions)))
}

/// The original projection alone can issue a receipt for a selected counter row.
struct CounterRoster<'a> {
    original: &'a dyn OriginalProjection<NativeProjection>,
    context: &'a NativeReadContext,
    rows: Vec<CounterRow<'a>>,
}

impl CounterRoster<'_> {
    fn point(&self) -> Option<CounterPoint<'_>> {
        CounterPoint::guarded(self.context, &self.rows)
    }
}

fn preceding_roster<'a>(
    primary: &dyn OriginalProjection<NativeProjection>,
    context: &NativeReadContext,
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
) -> Result<Option<CounterRoster<'a>>> {
    let Some(original) = companion(primary, context, originals, Companion::PrecedingCounters)? else {
        return Ok(None);
    };
    let Some(context) = original.source().observation.snapshot_acquisition_context() else {
        return Ok(None);
    };
    let (snapshot, rows) = counter_snapshot(original)?;
    Ok(snapshot.coverage.complete_scope.then_some(CounterRoster { original, context, rows }))
}

fn select_windows(
    primary: &dyn OriginalProjection<NativeProjection>,
    point: CounterPoint<'_>,
    definitions: &Definitions<'_>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
) -> Result<StatementWindows> {
    let Some(middle) = preceding_roster(primary, point.context(), originals)? else {
        return Ok(StatementWindows::default());
    };
    let Some(middle_point) = middle.point() else {
        return Ok(StatementWindows::default());
    };
    let Some(current) =
        middle_point.interval_until(point, definitions, |position| middle.original.reference(position))?
    else {
        return Ok(StatementWindows::default());
    };
    StatementWindows::from_current(current, || {
        let Some(earlier) = preceding_roster(middle.original, middle.context, originals)? else {
            return Ok(None);
        };
        let Some(earlier_point) = earlier.point() else {
            return Ok(None);
        };
        earlier_point.interval_until(middle_point, definitions, |position| earlier.original.reference(position))
    })
}

fn bind_evidence(
    primary: &dyn OriginalProjection<NativeProjection>,
    defs: &dyn OriginalProjection<NativeProjection>,
    evidence: Vec<QueryEvidence<'_>>,
) -> Result<BTreeMap<String, StatementFindingEvidence>> {
    let mut query_evidence = BTreeMap::new();
    for row in evidence {
        let definition_ref = defs.reference(row.definition.position)?;
        let mut inputs = Vec::new();
        let mut seen = BTreeSet::new();
        for reference in
            [Some(primary.reference(row.counter)?), Some(definition_ref.clone()), row.earlier, row.baseline]
                .into_iter()
                .flatten()
        {
            if seen.insert(reference.key()?) {
                inputs.push(reference);
            }
        }
        let proof = StatementFindingEvidence {
            identity: row.definition.identity.clone(),
            sql: row.definition.sql.clone(),
            definition_ref,
            inputs,
        };
        if query_evidence.insert(row.id, proof).is_some() {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(query_evidence)
}
