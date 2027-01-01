use super::{
    DiagnosticEpisode, FindingContext, IncidentReferences, ReportPartsBuilder, Result, RetainedAccess, TelemetryRecord,
    explanations::Explanation, invalid,
};
use crate::Workload;
use crate::engines::{RankStatements, RetainedStatements, statement_report};
use crate::evidence::{NativeProjection, NativeRange};
use crate::retained_synthesis::{
    LaterHistory,
    collected_evidence::{captures_of, ranking},
};
use crate::telemetry::SourceObservation;
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::{case, ledger::whole_report, work_share};
use culprit_evidence::original_projection::{
    analysis::AnalysisBudget,
    finding::{FindingEvidence, FindingLinks},
    statements::CounterRoster,
    window::{PreparedPopulation, history::index::HistoryInput},
};
use culprit_model::{
    Engine, NativeQueryIdentity,
    derived_diagnosis::CollectedQueryPopulation,
    finding::{FindingStatement, QueryRef},
    ledger::UtcHour,
    locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::{
        family::{RecordedInterval, StatementFamily},
        heavy::HeavyStatement,
        share::{RankedStatements, RecognizedStatements},
    },
};
use culprit_protocol::{
    CountedHistory, CountedStatements, StatementObservation,
    blocking::{SeenWait, SeenWaits},
    derived_diagnosis::{
        DefinedQuery, DerivedFindingScope,
        participants::{
            DerivedParticipant, DerivedParticipantStatement as Statement, DerivedStatement, DerivedStatementIdentity,
            DerivedWhen,
        },
        responsibility::{Responsibility, StatementPart},
    },
};

/// What an incident needs so that its hour can be read again.
#[derive(Clone, Copy)]
pub(super) struct HourSources<'a> {
    pub rankings: &'a dyn ReportPartsBuilder,
    pub polls: &'a [SeenWaits],
}

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, TelemetryRecord>,
    catalogs: &crate::retained_synthesis::collected_evidence::catalogs::CatalogContext,
    polls: &[SeenWaits],
    context: &mut FindingContext<'_>,
) -> Result<()> {
    let original = selection.primary();
    let key = original.original().key()?;
    context.seen = recognized(original, context.engine.owner(), polls)?;
    let history = HistoryInput::<NativeRange>::require(original)?.index(None)?;
    let analyses = crate::retained_synthesis::collected_evidence::analyze_history(
        &history,
        &key,
        context.pipeline,
        catalogs,
        context.earlier,
        context.engine.roster(),
        |checked| {
            context.hours.extend(checked.hour.cloned());
            context.project(
                DerivedFindingScope::QueryHistory { population: checked.population.clone() },
                checked.report,
                checked.limitations,
                catalogs.inputs(),
                |finding| {
                    let statement = finding.facts.recorded_statement.as_deref().map(|recorded| &recorded.statement);
                    let found =
                        history.finding(checked.population, checked.query_inputs, &finding.queries, statement)?;
                    let links = catalogs.provenance.complete_links(
                        selection.all(),
                        &finding.facts.catalog_refs,
                        found.links,
                    )?;
                    Ok(FindingEvidence { links, ..found })
                },
            )
        },
    )?;
    let mut budget = AnalysisBudget::for_populations();
    for analysis in analyses {
        budget.admit(&analysis?)?;
    }
    // A verified, empty query history is still an evaluated capture.
    context.evaluated = true;
    Ok(())
}

/// The statement whose counters an incident of an engine is about. The latest row that shows it counts.
pub(super) fn of_incident(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
) -> Result<Option<DerivedParticipant>> {
    let affected = episode.signal.incident_statement();
    if let Some((original, position)) = originals.resolve(&episode.latest)?
        && episode.latest != episode.first
        && episode.original_observation_matches(original.source(), &original.records()[position].row().record)
        && let Some(newest) = from_record(original, position, affected)?
    {
        return with_its_part(newest, episode).map(Some);
    }
    let Some((original, position)) = originals.resolve(&episode.first)? else { return Ok(None) };
    from_record(original, position, affected)?.map(|first| with_its_part(first, episode)).transpose()
}

/// The statement had the trouble, unless the counters that opened the incident show that its own work is the reason.
fn with_its_part(measured: DerivedParticipant, episode: &DiagnosticEpisode) -> Result<DerivedParticipant> {
    if episode.signal.part_of_the_statement() != Some(StatementPart::DidTheWork) {
        return Ok(measured);
    }
    let [row] = measured.evidence.as_slice() else { return Err(locate_error!(invalid())) };
    let ([Statement::Suffered { statement }], [seen]) = (measured.statements.as_slice(), measured.roles.as_slice())
    else {
        return Err(locate_error!(invalid()));
    };
    DerivedParticipant::did_the_work(statement.clone(), seen.when.clone(), row.clone())
}

/// Adds who held up the statement of an engine's own incident, if its counters show that it waited for locks.
pub(super) fn held_up(
    said: Explanation,
    episode: &DiagnosticEpisode,
    engine: Engine,
    polls: &[SeenWaits],
) -> Result<Explanation> {
    let signal = &episode.signal;
    let (Some(statement), Some(StatementPart::WaitedForLocks(during)), Some(engine)) = (
        signal.incident_statement(),
        signal.part_of_the_statement(),
        crate::engines::builtin_analysis_policies().recorded_statements(engine),
    ) else {
        return Ok(said);
    };
    let kept = polls.iter().flat_map(|page| &page.kept);
    let seen = kept.filter(|wait| during.contains(&wait.at.canonical()));
    case::of_waiting_statement(said, &[statement], engine, signal.declared().responsible, seen)
}

/// Where an hour was read.
pub(super) struct Recorded<'a> {
    pub original: &'a NativeProjection<'a>,
    /// The texts of its statements, if another capture has them.
    pub definitions: Option<&'a NativeProjection<'a>>,
    pub history: &'a CollectedQueryPopulation,
}

/// The incident of a statement that needed a large part of an hour. The hour is ranked again, as for its findings, so both
/// say the same about the statement.
pub(super) fn of_hour(
    recorded: &Recorded<'_>,
    opened: &HeavyStatement,
    engine: RetainedAccess<'_>,
    rule: Responsibility,
    sources: Option<HourSources<'_>>,
) -> Result<Explanation> {
    let said = work_share::incident::explanation(opened);
    let Some(HourSources { rankings, polls }) = sources else { return Ok(said) };
    let rank = ranking(rankings, engine);
    let source = recorded.original.source();
    let (found, is_counted) = match (source.query_history(), source.logged_parts()) {
        (Some(_), _) => (recorded.in_history(opened, engine, rank)?, false),
        (None, Some(_)) => (recorded.in_report(opened, engine, rank)?, false),
        (None, None) => (recorded.in_counters(opened, engine, &rank)?, true),
    };
    let Some((statement, FindingEvidence { text, measured: Some(measured), .. })) = found else { return Ok(said) };
    let seen = recognized(recorded.original, engine.owner(), polls)?;
    let counted: Vec<_> = statement.statement.members.iter().map(|member| member.query.clone()).collect();
    let waited = case::waited_for_locks(&statement);
    let said = case::of_recorded_work(said, opened, statement, text, measured, rule, &seen)?;
    let engine = crate::engines::builtin_analysis_policies().recorded_statements(engine.owner());
    let (true, true, Some(engine)) = (is_counted, waited, engine) else { return Ok(said) };
    // Counters say nothing that a poll could be recognized by. So the engine says which of the requests ran the statement.
    let seen = seen_in(polls, UtcHour::containing(&opened.hour));
    case::of_waiting_statement(said, &counted.iter().collect::<Vec<_>>(), engine, rule, seen)
}

/// The waits that polls saw in this hour.
fn seen_in(polls: &[SeenWaits], hour: UtcHour) -> impl Iterator<Item = &SeenWait> {
    polls.iter().flat_map(|page| &page.kept).filter(move |wait| UtcHour::containing(&wait.at) == hour)
}

impl Recorded<'_> {
    fn in_history(
        &self,
        opened: &HeavyStatement,
        engine: RetainedAccess<'_>,
        rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
    ) -> Result<Option<(FindingStatement, FindingEvidence)>> {
        let history = HistoryInput::<NativeRange>::require(self.original)?.index(None)?;
        // Nobody looks at the plans here.
        for population in history.prepare(engine.owner(), |_| Ok(None), rank)? {
            let PreparedPopulation { population, query_inputs, workload, .. } = population?;
            let Some(workload) = workload.filter(|_| population == *self.history) else { continue };
            if let Some((statement, queries)) = ranked(&workload, opened) {
                let of = Some(&statement.statement);
                let evidence = history.finding(&population, &query_inputs, &queries, of)?;
                return Ok(Some((statement, evidence)));
            }
        }
        Ok(None)
    }

    /// A report has the text of a statement in the row that counts its runs.
    fn in_report(
        &self,
        opened: &HeavyStatement,
        engine: RetainedAccess<'_>,
        rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
    ) -> Result<Option<(FindingStatement, FindingEvidence)>> {
        let Some(logged) = captures_of(&engine.owner().id()).logged_work(self.original)? else { return Ok(None) };
        let Some(found) = whole_report(&logged).and_then(rank) else { return Ok(None) };
        let Some(statement) = statement_of(&found.ranked, opened) else { return Ok(None) };
        let is_it = |query: &NativeQueryIdentity| statement.members.iter().any(|member| member.query == *query);
        let Some(row) = logged.statements.iter().find(|row| is_it(&row.identity)) else { return Ok(None) };
        let measured = self.original.reference(row.row)?;
        let (identity, sql) = (row.identity.clone(), row.sql.clone());
        let text = DefinedQuery { identity, reference: measured.clone(), sql };
        let links = FindingLinks::first([Ok(measured)])?;
        let evidence = FindingEvidence { text: Some(text), ..FindingEvidence::of_rows(links) };
        Ok(Some((work_share::facts_of(&found.ranked, statement), evidence)))
    }

    fn in_counters(
        &self,
        opened: &HeavyStatement,
        engine: RetainedAccess<'_>,
        rank: RankStatements<'_>,
    ) -> Result<Option<(FindingStatement, FindingEvidence)>> {
        let is_of_history = |counted: CountedHistory| counted.population == *self.history;
        if !self.original.source().counted_history().is_some_and(is_of_history) {
            return Err(locate_error!(invalid()));
        }
        let originals: Vec<_> = [Some(self.original), self.definitions].into_iter().flatten().collect();
        let counters = CounterRoster::open::<NativeRange>(self.original)?;
        let Some(report) = statement_report(&engine.owner().id()) else { return Ok(None) };
        // Without any text there is no report, because nobody knows which entries are one statement.
        let projected = report.project_retained(&counters, &originals, rank)?;
        let Some(RetainedStatements { workload: Some(workload), query_evidence, .. }) = projected else {
            return Ok(None);
        };
        let Some((statement, queries)) = ranked(&workload, opened) else { return Ok(None) };
        let evidence = query_evidence.finding(&queries, Some(&statement.statement))?;
        Ok(Some((statement, evidence)))
    }
}

/// The statement of an incident among those of an hour, with its queries.
fn ranked(workload: &Workload, opened: &HeavyStatement) -> Option<(FindingStatement, Vec<QueryRef>)> {
    let statement = statement_of(workload.contributors.as_ref()?, opened)?;
    Some((*work_share::facts(workload, statement)?, work_share::queries_of(workload, &statement.id)))
}

fn statement_of<'r>(ranked: &'r RankedStatements, opened: &HeavyStatement) -> Option<&'r StatementFamily> {
    ranked.statements.iter().find(|one| one.members.iter().any(|member| opened.queries.contains(&member.query)))
}

/// The waits in which the history of this hour knows a statement.
fn recognized(original: &NativeProjection<'_>, engine: Engine, polls: &[SeenWaits]) -> Result<Vec<SeenWait>> {
    if polls.is_empty() {
        return Ok(Vec::new());
    }
    Ok(LaterHistory::of(engine, original)?.map(|history| history.recognize(polls)).unwrap_or_default())
}

/// The SQL that a read has beside the counters of this statement.
pub(super) fn shown_text(original: &NativeProjection<'_>, counted: &NativeQueryIdentity) -> Result<DefinitionPayload> {
    for record in original.records() {
        if let TelemetryRecord::Operational(observation) = &record.row().record
            && let Some(CountedStatements::Shown(shown)) = observation.counted_statements()
            && let Some(definition) = shown.definitions.iter().find(|definition| definition.identity == *counted)
        {
            let is_own = SourceObservation::accepts_shown_statements(original.source(), shown)?;
            return is_own.then(|| definition.sql.clone()).ok_or_else(|| locate_error!(invalid()));
        }
    }
    Ok(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
}

/// `None` for a row that names no statement. A row of the activity names a request, which the first reading shows. A row
/// can have the counters of several statements, and then `affected` says which one is meant.
pub fn from_record(
    original: &NativeProjection<'_>,
    position: usize,
    affected: Option<&NativeQueryIdentity>,
) -> Result<Option<DerivedParticipant>> {
    let record = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
    match &record.row().record {
        TelemetryRecord::Operational(observation) => {
            let listed = SourceObservation::listed_statements(original.source(), observation);
            let Some(points) = listed else { return Ok(None) };
            let sample = match (points.as_slice(), affected) {
                (points, Some(affected)) => points.iter().find(|point| point.sample().identity == *affected),
                ([only], None) => Some(only),
                (_, None) => None,
            };
            let Some(sample) = sample.map(|point| point.sample()) else { return Ok(None) };
            let statement = DerivedStatement {
                identity: Some(DerivedStatementIdentity::StatementCounters(sample.identity.clone())),
                ..DerivedStatement::new(shown_text(original, &sample.identity)?)
            };
            let when = DerivedWhen::look(sample.observed_at.canonical());
            Ok(Some(DerivedParticipant::without_session(statement, when, None, original.reference(position)?)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::{HistoryInput, HourSources, NativeRange, ReportPartsBuilder, TelemetryRecord};
    use crate::retained_synthesis::collected_evidence::analyze_in;
    use crate::retained_synthesis::report_parts::ReportInput;
    use crate::test_support::captures::{self, ReadOnlyFixture};
    use culprit_check_kit::recorded_statement::{
        CallLevel, FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash,
        StatementIdentity, TextKey,
    };
    use culprit_evidence::analytical::evidence::EvidenceFamily;
    use culprit_model::{
        NativePlanIdentity,
        derived_diagnosis::{CollectedAnalysisLimit, LimitedPart},
        finding::QueryRef,
        runtime_measurement::RuntimeMetricKey,
        workload::family::RecordedQuery,
    };

    /// The example's own engine can't tell which queries are one statement. Here each text is one.
    struct EachText;

    impl RecordedStatements for EachText {
        fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
            Some(StatementIdentity {
                hash: StatementHash::NotKept { schema: "public" },
                text_key: TextKey::NotKept,
                text: query.text,
                told_apart_by: Default::default(),
                object: None,
                object_lookup: None,
                level: CallLevel::NotRecorded,
            })
        }

        fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
            None
        }

        fn find(&self, _: &SeenRunning<'_>, _: &[RecordedName<'_>], _: bool) -> FoundQueries {
            FoundQueries::Unknown
        }

        fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
            None
        }
    }

    struct Ranks(crate::analysis::Pipeline);

    impl ReportPartsBuilder for Ranks {
        fn recorded_statements(&self, _: culprit_model::Engine) -> Option<&'static dyn RecordedStatements> {
            Some(&EachText)
        }
        fn required_capabilities(
            &self,
            roster: &culprit_model::Roster,
        ) -> std::collections::BTreeSet<culprit_model::Capability> {
            self.0.required_capabilities(roster)
        }
        fn responsible(
            &self,
            check: &culprit_model::CheckId,
        ) -> culprit_model::Result<culprit_protocol::derived_diagnosis::responsibility::Responsibility> {
            self.0.responsible(check)
        }
        fn build(&self, input: ReportInput<'_>) -> culprit_model::Result<crate::Report> {
            self.0.build(input)
        }
    }

    /// The incident of the statement that these queries belong to. It needed most of an hour.
    fn heavy(queries: Vec<super::NativeQueryIdentity>) -> super::HeavyStatement {
        use culprit_model::workload::{
            family::{StatementId, WorkExtent},
            heavy::{HeavyMeasure, HeavyWork},
        };
        let work = HeavyWork {
            measure: HeavyMeasure::Elapsed,
            own: 900,
            whole: 1_000,
            extent: WorkExtent::Exact,
            highest_before: 20,
            hours_read: 24,
            last: None,
            is_unusual: true,
        };
        super::HeavyStatement {
            statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
            text_rules: culprit_checks::query_family::recorded::TEXT_RULES,
            hour: culprit_model::UtcInstant::parse("2020-01-01T11:00:00Z").unwrap(),
            so_far: None,
            queries,
            work: vec![work],
        }
    }

    /// The incident of a statement and the finding of the same hour can't say two different things.
    #[tokio::test]
    async fn the_incident_of_an_expensive_hour_names_its_statement_as_the_finding_does() {
        use super::{Recorded, RetainedAccess, case, of_hour};
        use culprit_model::derived_diagnosis::DerivedAttributionStatus;
        use culprit_protocol::query_definitions::StatementReferencesExt;

        let (source, rows) = captures::orders_history();
        let families = [
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ];
        let capture = ReadOnlyFixture::capture_selected(source, rows, 480, "2020-01-01T12:00:00Z", &families).await;
        let original = capture.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let pipeline = Ranks(crate::analysis::Pipeline::builtin());
        let population = analyze_in(&capture, None, &pipeline.0, &roster).unwrap().analyses[0].population.clone();
        let query = original
            .records()
            .iter()
            .find_map(|row| match &row.row().record {
                TelemetryRecord::QueryRuntime(runtime) => runtime.key.references.query_identity(),
                _ => None,
            })
            .unwrap();
        let opened = heavy(vec![query]);
        let engine = RetainedAccess::resolve(&roster, original.source().target.engine()).unwrap();

        let recorded = Recorded { original: &original, definitions: None, history: &population };
        let unranked = of_hour(&recorded, &opened, engine, case::who::HEAVY_STATEMENT, None).unwrap();
        assert!(unranked.participants.is_empty() && !unranked.claims.is_empty());
        let mut answer = case::CaseExplanation::default();
        let sources = HourSources { rankings: &pipeline, polls: &[] };
        answer.add(of_hour(&recorded, &opened, engine, case::who::HEAVY_STATEMENT, Some(sources)).unwrap()).unwrap();
        let case::JudgedExplanation { explanation, verdict } = answer.judge(case::who::HEAVY_STATEMENT);
        assert_eq!(verdict.status, DerivedAttributionStatus::StatementConfirmed, "{:#?}", explanation.participants);
        assert!(!verdict.impact.shares.is_empty() && verdict.impact.score > 0.0, "{:?}", verdict.impact);
        let [statement] = explanation.participants.entries[0].statements.as_slice() else { panic!("one statement") };
        assert!(statement.statement().sql.is_available());
    }

    #[test]
    fn an_hour_has_the_waits_from_its_first_moment_to_its_last() {
        use culprit_model::{CaptureIdentity, UtcInstant, ledger::UtcHour, plan::digest};
        use culprit_protocol::{
            DiagnosticCaptureRef,
            blocking::{SeenWait, SeenWaits},
        };
        let wait = |at: &str| SeenWait {
            at: UtcInstant::parse(at).unwrap(),
            capture: DiagnosticCaptureRef {
                capture: CaptureIdentity { observation_id: at.into(), revision: None },
                manifest_sha256: digest(b"manifest").into(),
                source_scope_id: digest(b"source"),
            },
            waiting: 1,
            longest: None,
            taken: Default::default(),
        };
        let page = |hour: &str, waits: [&str; 2]| SeenWaits {
            waited_for: None,
            hour: UtcInstant::parse(hour).unwrap(),
            kept: waits.map(wait).into(),
            others: 0,
            longest_other: None,
        };
        let polls = [
            page("2020-01-01T10:00:00Z", ["2020-01-01T10:00:00Z", "2020-01-01T10:59:59Z"]),
            page("2020-01-01T11:00:00Z", ["2020-01-01T11:00:00Z", "2020-01-01T11:59:59Z"]),
        ];
        let hour = UtcHour::containing(&polls[1].hour);
        assert_eq!(super::seen_in(&polls, hour).collect::<Vec<_>>(), polls[1].kept.iter().collect::<Vec<_>>());
    }

    /// The report of a server's log has a row for each statement that ran.
    #[tokio::test]
    async fn the_hour_of_a_statement_in_a_log_shows_the_row_and_the_text_of_that_statement() {
        use super::{Recorded, RetainedAccess, ranking};
        use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
        use culprit_clickhouse_knowledge::evidence::{
            CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseLoggedWork, ClickHouseObservation, ClickHousePopulation,
            ClickHousePopulationPart, ClickHouseQueryFamily, ClickhouseFact,
        };
        use culprit_model::{DatabaseIdentity, SourceContinuity, StateSourceCoverage, plan::DefinitionPayload};
        use culprit_protocol::SourcePartition;

        // The log has two full parts of the hour.
        const REPORT: &str = "2020-01-01T12:04:00Z";
        let roster = culprit_portable_roster::builtin_roster();
        let clickhouse = roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
        let ran = |executions, elapsed_ms| ClickHouseLoggedWork { executions, elapsed_ms, ..Default::default() };
        let texts = [("11", "SELECT total FROM orders"), ("12", "SELECT name FROM carts")];
        let points = texts.map(|(family, sql)| {
            ClickHouseObservation::QueryFamily(ClickHouseQueryFamily {
                resources: None,
                node: "node-a".into(),
                database: "shop".into(),
                family: family.into(),
                from: "2020-01-01T11:49:00Z".into(),
                until: REPORT.into(),
                population: ClickHousePopulation {
                    executions: 8,
                    elapsed_ms: 8_000,
                    families: 2,
                    parts: vec![ClickHousePopulationPart { families: 2, work: ran(4, 4_000) }; 2],
                },
                parts: vec![ran(2, 2_000); 2],
                first_seen: "2020-01-01T11:51:00Z".into(),
                last_seen: "2020-01-01T11:59:00Z".into(),
                sample: DefinitionPayload::sql_with_grammar(sql, clickhouse.grammar()),
                executions: 4,
                failures: 0,
                elapsed_ms: 4_000,
                max_ms: 1_000,
                rows_read: 0,
                bytes_read: 0,
                rows_returned: 0,
            })
        });
        let queries = texts.map(|(family, _)| super::NativeQueryIdentity {
            query_id: family.into(),
            qualifiers: [("node".into(), "node-a".into()), ("database".into(), "shop".into())].into(),
        });
        let name = points[0].source_name();
        let source = CollectionDescription {
            target: DatabaseIdentity::server(clickhouse.id(), "shop", "db.invalid", 8443, Some("node-a".into())).into(),
            partition: SourcePartition::Target,
            source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: REPORT.into(),
                observed_until: "2020-01-01T12:04:01Z".into(),
                records: 2,
                sources: vec![StateSourceCoverage::collected(name.into(), 2)],
            }),
        };
        let rows = points.map(|point| {
            let key = point.identity().key().unwrap();
            let fact = ClickhouseFact::Observation(Box::new(point)).into();
            TelemetryRecord::Operational(crate::Observation::engine_sample(name, key, fact))
        });
        let families = [EvidenceFamily::OperationalSamples];
        let capture = ReadOnlyFixture::capture_selected(source, rows.into(), 1, REPORT, &families).await;
        let original = capture.verified_original().unwrap();
        let history = original.source().counted_history().unwrap().population;
        let recorded = Recorded { original: &original, definitions: None, history: &history };
        let engine = RetainedAccess::resolve(&roster, clickhouse.id()).unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        for (at, (query, (_, sql))) in queries.into_iter().zip(texts).enumerate() {
            let opened = heavy(vec![query.clone()]);
            let (_, found) = recorded.in_report(&opened, engine, ranking(&pipeline, engine)).unwrap().unwrap();
            assert_eq!(found.measured, Some(original.reference(at).unwrap()));
            let text = found.text.unwrap();
            assert_eq!((text.identity, text.sql.whole_text()), (query, Some(sql)));
        }
    }

    /// One record can carry the counters of up to a hundred statements.
    #[tokio::test]
    async fn a_record_of_several_statements_names_the_affected_one_and_never_just_any() {
        use super::{DerivedStatementIdentity, from_record};
        use crate::{Observation, ObservationBody, telemetry::SourceObservation};
        use culprit_model::{MeasurementScope, plan::DefinitionPayload, workload::StatementOrigin};
        use culprit_protocol::{
            ShownStatements,
            query_definitions::{NativeDefinitionIdentity, QueryDefinition},
        };
        let (mut source, rows) = captures::statement_work();
        let rows = rows.iter().map(|row| row.operational().unwrap()).collect::<Vec<_>>();
        let samples = rows.iter().map(|row| match &row.body {
            ObservationBody::StatementCounters(sample) => (**sample).clone(),
            _ => panic!("one statement in each row"),
        });
        let mut samples = samples.collect::<Vec<_>>();
        // The statements of one record were read at the same moment.
        let read_at = samples[0].observed_at.clone();
        samples.iter_mut().for_each(|sample| sample.observed_at = read_at.clone());
        let [first, second] = [0, 1].map(|at| samples[at].identity.clone());
        let block = culprit_protocol::StatementCounterBlock { samples, earlier: None };
        let key = block.key().unwrap();
        let body = ObservationBody::StatementCounterBlock(Box::new(block));
        let record = Observation::sample(rows[0].source.as_str(), key, body);
        // The text of each statement is in another record, beside those of the others.
        let texts = ["SELECT total FROM orders", "DELETE FROM carts"];
        let texts = texts.map(|sql| DefinitionPayload::from_redacted_text(sql.into()));
        let definitions = [&first, &second].into_iter().zip(&texts).map(|(identity, sql)| QueryDefinition {
            id: identity.definition_id(&source).unwrap(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            identity: identity.clone(),
            variant_family: None,
            context: Default::default(),
            context_available: false,
            source_text_bytes: None,
            sql: sql.clone(),
        });
        let shown = ShownStatements { scope: MeasurementScope::Database, definitions: definitions.collect() };
        let body = ObservationBody::ShownStatements(Box::new(shown));
        let shown = Observation::sample(rows[0].source.as_str(), ShownStatements::KEY, body);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("one read") };
        (snapshot.records, snapshot.sources[0].records) = (2, 2);

        let record = [record, shown].map(TelemetryRecord::Operational).into();
        let families = [EvidenceFamily::OperationalSamples];
        let capture = ReadOnlyFixture::capture_selected(source, record, 496, "2020-01-01T12:00:00Z", &families).await;
        let original = capture.verified_original().unwrap();
        let named = |affected: Option<&_>| {
            let measured = from_record(&original, 0, affected).unwrap()?;
            let statement = measured.statements[0].statement();
            Some((statement.identity.clone()?, statement.sql.clone()))
        };
        for (affected, sql) in [&first, &second].into_iter().zip(texts) {
            let identity = DerivedStatementIdentity::StatementCounters(affected.clone());
            assert_eq!(named(Some(affected)), Some((identity, sql)));
        }
        let mut gone = first.clone();
        gone.query_id.push_str("-gone");
        assert_eq!([named(Some(&gone)), named(None)], [None, None]);
    }

    #[tokio::test]
    async fn the_analysis_names_the_query_that_it_left_out_because_its_text_did_not_come_in_time() {
        use super::{DefinitionPayload, PayloadUnavailable};
        let (source, mut rows) = captures::orders_history();
        let not_in_time = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime };
        for row in &mut rows {
            if let TelemetryRecord::QueryDefinition(definition) = row {
                definition.sql = not_in_time.clone();
            }
        }
        let families =
            [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions, EvidenceFamily::QueryRuntime];
        let capture = ReadOnlyFixture::capture_selected(source, rows, 495, "2020-01-01T12:00:00Z", &families).await;
        let original = capture.verified_original().unwrap();
        let is_runtime = |row: &TelemetryRecord| matches!(row, TelemetryRecord::QueryRuntime(_));
        let runtime = original.records().iter().position(|row| is_runtime(&row.row().record)).unwrap();

        // No check reads a query without its text, and nothing may take that for a healthy one.
        let roster = culprit_portable_roster::builtin_roster();
        let analyses = analyze_in(&capture, None, &crate::analysis::Pipeline::builtin(), &roster).unwrap();
        let [analysis] = analyses.analyses.as_slice() else { panic!("one population") };
        assert!(analysis.query_inputs.is_empty());
        let row = original.records()[runtime].row().record_id.clone().map(LimitedPart::Row);
        assert!(
            analysis
                .limitations
                .iter()
                .any(|limit| { limit.about == row && limit.reason == CollectedAnalysisLimit::QueryTextUnavailable })
        );
    }

    /// One query with a plan for each average time in milliseconds. The first plan has a second row.
    async fn history_of_plans(averages: impl Iterator<Item = f64>) -> crate::evidence::EvidenceCapture {
        use culprit_protocol::query_definitions::NativeDefinitionIdentity;
        let (source, rows) = captures::orders_history();
        let (mut sample, mut captured) = ((None, None), vec![]);
        for row in rows {
            match row {
                TelemetryRecord::QueryDefinition(_) => captured.push(row),
                TelemetryRecord::PlanDefinition(plan) => sample.0 = Some(plan),
                TelemetryRecord::QueryRuntime(runtime) => sample.1 = Some(runtime),
                _ => (),
            }
        }
        let (Some(plan), Some(runtime)) = sample else { panic!("a plan and its runtime") };
        for (number, average) in averages.enumerate() {
            let (mut plan, mut runtime) = (plan.clone(), runtime.clone());
            plan.identity.plan_id = format!("plan-{number}");
            plan.id = plan.identity.definition_id(&source).unwrap();
            let reference = runtime.key.references.plan.as_mut().unwrap();
            (reference.native, reference.definition_id) = (plan.identity.native(), Some(plan.id.clone()));
            runtime.executions = culprit_model::Counter::new(1);
            let duration = runtime.metrics.iter_mut().find(|metric| metric.key == RuntimeMetricKey::Duration).unwrap();
            duration.average = Some(average);
            (duration.minimum, duration.maximum, duration.standard_deviation) = (None, None, None);
            captured.push(TelemetryRecord::PlanDefinition(plan));
            for part in 0..if number == 0 { 2 } else { 1 } {
                runtime.key.native.id = format!("fragment-{number}-{part}");
                captured.push(TelemetryRecord::QueryRuntime(runtime.clone()));
            }
        }
        let families =
            [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions, EvidenceFamily::QueryRuntime];
        ReadOnlyFixture::capture_selected(source, captured, 480, "2020-01-01T12:00:00Z", &families).await
    }

    #[tokio::test]
    async fn a_finding_about_300_plans_links_the_costliest_ones_whatever_order_the_rows_arrive_in() {
        // Each of the two rows of the first plan is cheap. Together they cost more than 60 other plans.
        let capture = history_of_plans((0..300_u32).map(|n| if n == 0 { 30.5 } else { f64::from(n * 7 % 300) })).await;
        let roster = culprit_portable_roster::builtin_roster();
        let analyses = analyze_in(&capture, None, &crate::analysis::Pipeline::builtin(), &roster).unwrap();
        let analysis = &analyses.analyses[0];
        let query = [QueryRef { id: analysis.query_inputs[0].query_id.clone(), plan_node: None, note: None }];
        let original = capture.verified_original().unwrap();
        let mut reordered = original.clone();
        reordered.rows.reverse();
        let [answer, same] = [&original, &reordered].map(|original| {
            let history = HistoryInput::<NativeRange>::require(original).unwrap().index(None).unwrap();
            history.finding(&analysis.population, &analysis.query_inputs, &query, None).unwrap().links.finish()
        });
        assert_eq!(answer, same);
        let (links, unlinked) = answer;
        assert_eq!(unlinked.map(u32::from), Some(45));
        assert!(links.is_sorted_by_key(|link| link.row_ordinal));
        let times = original.records().iter().filter_map(|row| match &row.row().record {
            TelemetryRecord::QueryRuntime(runtime) => Some((row.row_ordinal(), runtime.total_time_ms().unwrap())),
            _ => None,
        });
        let mut linked = times.filter(|(row, _)| links.iter().any(|link| link.row_ordinal == *row)).collect::<Vec<_>>();
        linked.sort_by(|left, right| left.1.total_cmp(&right.1));
        let costs = linked.into_iter().map(|(_, time)| time).collect::<Vec<_>>();
        assert_eq!(costs, [30.5, 30.5].into_iter().chain((46..300).map(f64::from)).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn one_resolved_query_does_not_establish_a_single_origin_for_a_multi_query_finding() {
        let (source, rows) = captures::orders_history();
        let capture = ReadOnlyFixture::capture_selected(
            source,
            rows,
            470,
            "2020-01-01T12:00:00Z",
            &[
                EvidenceFamily::QueryDefinitions,
                EvidenceFamily::PlanDefinitions,
                EvidenceFamily::QueryRuntime,
                EvidenceFamily::QueryWaits,
            ],
        )
        .await;
        let original = capture.verified_original().unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        let analyses = analyze_in(&capture, None, &pipeline, &culprit_portable_roster::builtin_roster()).unwrap();
        let analysis = &analyses.analyses[0];
        let query = &analysis.query_inputs[0];
        let (_, row) = captures::finding();
        let mut finding = row.finding;
        let link = |id: &str| QueryRef { id: id.into(), plan_node: None, note: None };
        finding.queries = vec![link(&query.query_id)];
        let history = HistoryInput::<NativeRange>::require(&original).unwrap().index(None).unwrap();
        let known = history.finding(&analysis.population, &analysis.query_inputs, &finding.queries, None).unwrap();
        assert_eq!(known.text.unwrap().identity.query_id, query.references.query.as_ref().unwrap().native.id);
        assert_ne!(known.links, Default::default());
        let mut substituted = analysis.query_inputs.clone();
        substituted[0].measurements[0].native.id = "unrecorded-fragment".into();
        assert!(history.finding(&analysis.population, &substituted, &finding.queries, None).is_err());
        let mut rekeyed = analysis.query_inputs.clone();
        rekeyed[0].query_id = "another-query".into();
        assert!(history.finding(&analysis.population, &rekeyed, &[link("another-query")], None).is_err());
        finding.queries.push(link("absent-from-this-population"));
        let mixed = history.finding(&analysis.population, &analysis.query_inputs, &finding.queries, None).unwrap();
        assert_eq!(mixed.links, known.links);
        assert!(mixed.text.is_none());
    }
}
