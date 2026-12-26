//! What the analysis of an hour says about queries whose runs failed far more often than ever before.
use super::{CollectionDescription, DiagnosticEpisode, DiagnosticOriginalRow, SourceObservation, TelemetryRecord};
use culprit_checks::{
    ledger::{Ledger, hours_to_follow},
    query_family::recorded::TEXT_RULES,
};
use culprit_core::telemetry::HeavyStatementEvidence;
use culprit_model::{
    NativeQueryIdentity, UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::UtcHour,
    workload::{
        family::{StatementId, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
    },
};
use culprit_mssql::query_store::failure::from_runtime;
use culprit_protocol::{QueryExecutionPopulation, RecordedHour};

/// Each query of the capture that failed is a statement of its own.
pub fn failing_hour<'a>(
    source: &CollectionDescription,
    records: impl IntoIterator<Item = &'a TelemetryRecord>,
) -> RecordedHour {
    let SourceObservation::QueryHistory(history) = &source.observation else { panic!("a query history") };
    let at = |time: &str| UtcInstant::parse(time).unwrap();
    let (from, until) = (at(&history.interval.from), at(&history.interval.until));
    let hour = UtcHour::containing(&from);
    let (start, end) = (hour.start().unwrap(), hour.end().unwrap());
    let seconds = u32::try_from((until.datetime() - from.datetime()).num_seconds()).unwrap();
    let so_far = (until < end).then(|| ReadPart { from, until: until.clone(), seconds });
    let mut failed: Vec<(NativeQueryIdentity, u32)> = Vec::new();
    let mut populations = Vec::new();
    for record in records {
        let TelemetryRecord::QueryRuntime(row) = record else { continue };
        let Some(failure) = from_runtime(&source.target.engine(), &source.source, row) else { continue };
        let query =
            NativeQueryIdentity { query_id: failure.query.id.clone(), qualifiers: failure.query.qualifiers.clone() };
        let runs = u32::try_from(row.executions.get()).unwrap();
        populations.push(match history.population_binding.resolve(&row.key.native.qualifiers).unwrap() {
            QueryExecutionPopulation::Population(of) => CollectedQueryPopulation::Population { identity: of.clone() },
            _ => CollectedQueryPopulation::Unpartitioned,
        });
        match failed.iter_mut().find(|(known, _)| *known == query) {
            Some((_, all)) => *all += runs,
            None => failed.push((query, runs)),
        }
    }
    let heavy = failed.into_iter().map(|(query, runs)| HeavyStatement {
        statement: StatementId::HashOnly { hash: format!("{:0>16}", query.query_id), schema: None },
        text_rules: TEXT_RULES,
        hour: start.clone(),
        so_far: so_far.clone(),
        queries: vec![query],
        work: vec![HeavyWork {
            measure: HeavyMeasure::FailedRuns,
            own: runs,
            whole: runs,
            extent: WorkExtent::Exact,
            highest_before: 0,
            hours_read: 24,
            last: None,
            is_unusual: true,
        }],
    });
    let heavy = heavy.collect();
    let population = populations.pop().unwrap_or(CollectedQueryPopulation::Unpartitioned);
    assert!(populations.iter().all(|other| *other == population), "an hour is about one group of replicas");
    RecordedHour { heavy, ..RecordedHour::new(population, start.clone(), until.min(end)) }
}

/// The incident that such an hour opens, if the queries of only one statement failed in it.
pub fn failing_statement(source: &CollectionDescription, rows: &[DiagnosticOriginalRow<'_>]) -> DiagnosticEpisode {
    let hour = failing_hour(source, rows.iter().map(|row| row.record));
    let ledger = Ledger::of([], hours_to_follow(UtcHour::containing(&hour.hour)));
    let input = rows[0].reference.capture_ref();
    let evidence = HeavyStatementEvidence::new(source, &input, rows, &hour).unwrap();
    let mut update = evidence.observe(None, &ledger, "2020-01-01T12:00:01.000000000Z").unwrap().unwrap();
    let incident = update.checkpoint.episodes.pop().unwrap();
    assert!(update.checkpoint.episodes.is_empty());
    incident
}
