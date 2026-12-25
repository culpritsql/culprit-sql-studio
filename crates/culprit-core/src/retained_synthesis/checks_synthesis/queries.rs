use super::{
    DiagnosticEpisode, FindingContext, IncidentReferences, ReportPartsBuilder, Result, RetainedAccess, TelemetryRecord,
    explanations::Explanation, invalid,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::retained_synthesis::collected_evidence::ranking;
use crate::telemetry::SourceObservation;
use crate::{RetainedStatements, Workload, engines::RankStatements};
use culprit_checks::{case, work_share};
use culprit_evidence::original_projection::{
    analysis::AnalysisBudget,
    finding::FindingEvidence,
    statements::CounterRoster,
    window::{PreparedPopulation, history::index::HistoryInput},
};
use culprit_model::{
    NativeQueryIdentity,
    derived_diagnosis::CollectedQueryPopulation,
    finding::{FindingStatement, QueryRef},
    locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::{family::RecordedInterval, heavy::HeavyStatement, share::RecognizedStatements},
};
use culprit_protocol::{
    CountedHistory,
    derived_diagnosis::{
        DerivedFindingScope,
        participants::{DerivedParticipant, DerivedStatement, DerivedStatementIdentity, DerivedWhen},
    },
};

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, TelemetryRecord>,
    catalogs: &crate::retained_synthesis::collected_evidence::catalogs::CatalogContext,
    context: &mut FindingContext<'_>,
) -> Result<()> {
    let original = selection.primary();
    let key = original.original().key()?;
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

/// The statement that a measurement or a recorded failure is about.
///
/// Query Store's hour is captured again when more of its texts have been read, and each capture that shows the same
/// failure becomes the incident's latest one. That one can have a text the first one lacked, and it's still here when the
/// first has left the local queue. So the newest text counts. Without any, the newest reason for that does.
pub(super) fn of_incident(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
) -> Result<Option<DerivedParticipant>> {
    let affected = episode.signal.incident_statement();
    let opening = || match originals.resolve(&episode.first)? {
        Some((original, position)) => from_record(original, position, affected),
        None => Ok(None),
    };
    if let Some((original, position)) = originals.resolve(&episode.latest)?
        && episode.latest != episode.first
        && episode.original_observation_matches(original.source(), &original.records()[position].row().record)
        && let Some(newest) = from_record(original, position, affected)?
    {
        let earlier = if has_text(&newest) { None } else { opening()? };
        return Ok(Some(earlier.filter(has_text).unwrap_or(newest)));
    }
    opening()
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
    rankings: Option<&dyn ReportPartsBuilder>,
) -> Result<Explanation> {
    let said = work_share::incident::explanation(opened);
    let Some(rankings) = rankings else { return Ok(said) };
    let rank = ranking(rankings, engine);
    let found = match recorded.original.source().query_history() {
        Some(_) => recorded.in_history(opened, engine, rank)?,
        None => recorded.in_counters(opened, engine, &rank)?,
    };
    let Some((statement, FindingEvidence { text, measured: Some(measured), .. })) = found else { return Ok(said) };
    case::of_recorded_work(said, statement, text, measured, &DerivedWhen::look(opened.hour.canonical()))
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
        // Without the texts nobody knows which entries are one statement.
        let Some(definitions) = self.definitions else { return Ok(None) };
        let counters = CounterRoster::open::<NativeRange>(self.original)?;
        let statements = crate::native_spec(engine.owner()).statements();
        let projected = statements.project_retained(&counters, &[self.original, definitions], rank)?;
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
    let ranked = workload.contributors.iter().flat_map(|ranked| &ranked.statements);
    let mut own = ranked.filter(|one| one.members.iter().any(|member| opened.queries.contains(&member.query)));
    let statement = own.next()?;
    Some((*work_share::facts(workload, statement)?, work_share::queries_of(workload, &statement.id)))
}

fn has_text(measured: &DerivedParticipant) -> bool {
    measured.statements.iter().any(|known| known.statement().sql.is_available())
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
                ..DerivedStatement::new(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
            };
            let when = DerivedWhen::look(sample.observed_at.canonical());
            Ok(Some(DerivedParticipant::without_session(statement, when, None, original.reference(position)?)))
        }
        TelemetryRecord::QueryRuntime(_) => {
            let history = HistoryInput::<NativeRange>::require(original)?.index(None)?;
            history.measured_statement(position)
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::{HistoryInput, NativeRange, ReportPartsBuilder, TelemetryRecord};
    use crate::retained_synthesis::collected_evidence::analyze_in;
    use crate::retained_synthesis::report_parts::ReportInput;
    use crate::test_support::captures::{self, ReadOnlyFixture};
    use culprit_check_kit::recorded_statement::{
        CallLevel, RecordedStatements, StatementHash, StatementIdentity, TextKey,
    };
    use culprit_evidence::analytical::evidence::EvidenceFamily;
    use culprit_model::{
        derived_diagnosis::CollectedAnalysisLimit, finding::QueryRef, runtime_measurement::RuntimeMetricKey,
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
                level: CallLevel::NotRecorded,
            })
        }

        fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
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

    /// The incident of a statement and the finding of the same hour can't say two different things.
    #[tokio::test]
    async fn the_incident_of_an_expensive_hour_names_its_statement_as_the_finding_does() {
        use super::{HeavyStatement, Recorded, RetainedAccess, case, of_hour};
        use culprit_model::{
            UtcInstant,
            derived_diagnosis::DerivedAttributionStatus,
            workload::{
                family::{StatementId, WorkExtent},
                heavy::HeavyWork,
                share::WorkMeasure,
            },
        };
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
        let work = HeavyWork {
            measure: WorkMeasure::Elapsed,
            own_seconds: 900,
            whole_seconds: 1_000,
            extent: WorkExtent::Exact,
            highest_before_seconds: 20,
            hours_read: 24,
            last: None,
            is_unusual: true,
        };
        let opened = HeavyStatement {
            statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
            text_rules: culprit_checks::query_family::recorded::TEXT_RULES,
            hour: UtcInstant::parse("2020-01-01T11:00:00Z").unwrap(),
            so_far: None,
            queries: vec![query],
            work: vec![work],
        };
        let engine = RetainedAccess::resolve(&roster, original.source().target.engine()).unwrap();

        let recorded = Recorded { original: &original, definitions: None, history: &population };
        let unranked = of_hour(&recorded, &opened, engine, None).unwrap();
        assert!(unranked.participants.is_empty() && !unranked.claims.is_empty());
        let mut answer = case::CaseExplanation::default();
        answer.add(of_hour(&recorded, &opened, engine, Some(&pipeline)).unwrap()).unwrap();
        let case::JudgedExplanation { explanation, verdict } = answer.judge(case::who::MEASURED_STATEMENT);
        assert_eq!(verdict.status, DerivedAttributionStatus::StatementConfirmed, "{:#?}", explanation.participants);
        assert!(!verdict.impact.shares.is_empty() && verdict.impact.score > 0.0, "{:?}", verdict.impact);
        let [statement] = explanation.participants.entries[0].statements.as_slice() else { panic!("one statement") };
        assert!(statement.statement().sql.is_available());
    }

    #[tokio::test]
    async fn a_history_incident_links_its_measurement_and_only_the_definition_that_supplied_its_statement() {
        use super::{DefinitionPayload, DerivedStatementIdentity, PayloadUnavailable, from_record};
        use culprit_evidence::analytical::evidence::EvidenceReadBudget;
        use culprit_model::derived_diagnosis::DerivedPlanLink;
        use culprit_protocol::{
            DiagnosticEvidenceRef,
            derived_diagnosis::participants::{
                DerivedHistoryMatch as History, DerivedParticipantStatement as Statement, DerivedParticipants,
            },
        };

        let (source, rows) = captures::orders_history();
        let fixture =
            ReadOnlyFixture::capture_at(source, rows, 490, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
        let capture = fixture
            .read_selected(
                &[EvidenceFamily::QueryRuntime, EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions],
                EvidenceReadBudget::default(),
            )
            .await;
        let original = capture.verified_original().unwrap();
        let runtime = original
            .records()
            .iter()
            .position(|row| matches!(row.row().record, TelemetryRecord::QueryRuntime(_)))
            .unwrap();
        let (definition, sql) = original
            .records()
            .iter()
            .enumerate()
            .find_map(|(position, row)| {
                let TelemetryRecord::QueryDefinition(definition) = &row.row().record else { return None };
                Some((position, &definition.sql))
            })
            .unwrap();
        let measured = from_record(&original, runtime, None).unwrap().unwrap();
        let [Statement::Suffered { statement: query }] = measured.statements.as_slice() else {
            panic!("one statement")
        };
        assert!(query.sql.is_available());
        assert_eq!(&query.sql, sql);
        assert!(measured.actor.is_none());
        let measurement = original.reference(runtime).unwrap();
        assert_eq!(measured.evidence, vec![measurement.clone()]);
        let Some(History::Exact { query: found, plans, evidence }) = &query.history else {
            panic!("the measured query")
        };
        assert_eq!(query.identity, Some(DerivedStatementIdentity::QueryHistory(found.clone())));
        assert!(plans.iter().all(|plan| plan.link == DerivedPlanLink::Historical) && !plans.is_empty());
        assert_eq!(evidence, &vec![measurement.clone(), original.reference(definition).unwrap()]);

        let is_accepted = |change: &dyn Fn(&mut Vec<DiagnosticEvidenceRef>)| {
            let mut changed = measured.clone();
            let [Statement::Suffered { statement }] = changed.statements.as_mut_slice() else {
                panic!("one statement")
            };
            let Some(History::Exact { evidence, .. }) = &mut statement.history else { panic!("the measured query") };
            change(evidence);
            DerivedParticipants::default().add(changed).is_ok()
        };
        assert!(is_accepted(&|_| ()));
        assert!(!is_accepted(&|evidence| drop(evidence.pop())), "a text without the row that has it");
        let foreign = culprit_model::plan::digest(b"foreign manifest");
        assert!(!is_accepted(&|evidence| evidence[1].manifest_sha256.clone_from(&foreign)));
        assert!(!is_accepted(&|evidence| drop(evidence.remove(0))), "a text without a measurement");

        let partial = fixture.read_selected(&[EvidenceFamily::QueryRuntime], EvidenceReadBudget::default()).await;
        let original = partial.verified_original().unwrap();
        let unlinked = from_record(&original, 0, None).unwrap().unwrap();
        DerivedParticipants::default().add(unlinked.clone()).unwrap();
        let unlinked = unlinked.statements[0].statement();
        let Some(History::Exact { evidence, .. }) = &unlinked.history else { panic!("the measured query") };
        assert_eq!(evidence, &vec![measurement]);
        assert_eq!(unlinked.sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    }

    /// One record can carry the counters of up to a hundred statements.
    #[tokio::test]
    async fn a_record_of_several_statements_names_the_affected_one_and_never_just_any() {
        use super::{DerivedStatementIdentity, from_record};
        use crate::{Observation, ObservationBody, telemetry::SourceObservation};
        let (mut source, rows) = captures::statement_work();
        let rows = rows.iter().map(|row| row.operational().unwrap()).collect::<Vec<_>>();
        let samples = rows.iter().map(|row| match &row.body {
            ObservationBody::StatementCounters(sample) => (**sample).clone(),
            _ => panic!("one statement in each row"),
        });
        let samples = samples.collect::<Vec<_>>();
        let [first, second] = [0, 1].map(|at| samples[at].identity.clone());
        let block = culprit_protocol::StatementCounterBlock { samples, earlier: None };
        let key = block.key().unwrap();
        let body = ObservationBody::StatementCounterBlock(Box::new(block));
        let record = Observation::sample(rows[0].source.as_str(), key, body);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("one read") };
        (snapshot.records, snapshot.sources[0].records) = (1, 1);

        let record = vec![TelemetryRecord::Operational(record)];
        let families = [EvidenceFamily::OperationalSamples];
        let capture = ReadOnlyFixture::capture_selected(source, record, 496, "2020-01-01T12:00:00Z", &families).await;
        let original = capture.verified_original().unwrap();
        let named = |affected: Option<&_>| {
            let measured = from_record(&original, 0, affected).unwrap()?;
            measured.statements[0].statement().identity.clone()
        };
        for affected in [&first, &second] {
            assert_eq!(named(Some(affected)), Some(DerivedStatementIdentity::StatementCounters(affected.clone())));
        }
        let mut gone = first.clone();
        gone.query_id.push_str("-gone");
        assert_eq!([named(Some(&gone)), named(None)], [None, None]);
    }

    #[tokio::test]
    async fn an_incident_says_that_its_statement_did_not_come_in_time_and_the_analysis_names_the_query_it_left_out() {
        use super::{DefinitionPayload, PayloadUnavailable, from_record};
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
        let measured = from_record(&original, runtime, None).unwrap().unwrap();
        assert_eq!(measured.statements[0].statement().sql, not_in_time);

        // No check reads a query without its text, and nothing may take that for a healthy one.
        let roster = culprit_portable_roster::builtin_roster();
        let analyses = analyze_in(&capture, None, &crate::analysis::Pipeline::builtin(), &roster).unwrap();
        let [analysis] = analyses.analyses.as_slice() else { panic!("one population") };
        assert!(analysis.query_inputs.is_empty());
        let id = &original.records()[runtime].row().record_id;
        assert!(
            analysis.limitations.iter().any(|limit| {
                &limit.record_id == id && limit.reason == CollectedAnalysisLimit::QueryTextUnavailable
            })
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
