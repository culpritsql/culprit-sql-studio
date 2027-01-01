use super::{DiagnosticEpisode, explanations::IncidentExplanations};
use crate::evidence::{EvidenceCapture, NativeProjection};
use crate::retained_synthesis::{EarlierAnalyses, EarlierAnswers};
use crate::telemetry::{
    CollectionDescription, DiagnosticOriginalRow, DiagnosticReport, HeavyStatementEvidence, RuntimeMeasurement,
    SourceObservation, TelemetryRecord, read_context,
};
use crate::test_support::{
    captures::{self, ReadOnlyFixture},
    failing_hour, unpartitioned,
};
use culprit_checks::case::{CasePart, JudgedExplanation};
use culprit_evidence::{analytical::evidence::EvidenceFamily, original_projection::references::RefusedOriginal};
use culprit_model::{
    Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SourceContinuity, TelemetryInterval,
    error_detail::{DeliveryProblem, OutboxProblem},
    i18n::MessageValue,
    message,
    plan::{
        DefinitionPayload,
        PayloadUnavailable::{self, NotCollected, NotInTime},
    },
    runtime_measurement::{
        NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit,
        StatementReferences,
    },
    workload::StatementOrigin,
};
use culprit_protocol::{
    CollectionTarget, QueryHistoryDescription, QueryHistoryPopulationBinding, SourcePartition,
    derived_diagnosis::{DerivedCase, DerivedClaim, explanation::IncidentExplanation},
    diagnostic_revision::RevisionEvidence,
    query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition, StatementReferencesExt},
};

const TEXT: &str = "UPDATE shop.orders SET state = ? WHERE id = ?";

pub(in super::super) fn text() -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(TEXT.into())
}

fn missing(reason: PayloadUnavailable) -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason }
}

/// One capture of the same hour of Query Store, in which every run of one query failed.
async fn capture(sequence: u64, sql: DefinitionPayload, query_compiled_at: &str) -> EvidenceCapture {
    let mut owner = read_context();
    let CollectionTarget::Database(database) = &mut owner.target else { panic!("a database") };
    database.incarnation = Some("shop-incarnation".into());
    let source = CollectionDescription {
        target: owner.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "8".into(),
                from: "2020-01-01T11:00:00Z".into(),
                until: "2020-01-01T12:00:00Z".into(),
            },
            recording: culprit_protocol::IntervalRecording::Throughout,
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            acquisition_owner: Some(Box::new(owner)),
            population_catalog: Some(unpartitioned()),
            population_binding: QueryHistoryPopulationBinding::Unpartitioned,
            waits: None,
            unlisted: vec![],
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
    };
    let query = NativeQueryIdentity {
        query_id: "3".into(),
        qualifiers: [
            ("context_settings_id".into(), "5".into()),
            ("object_id".into(), "0".into()),
            ("query_hash".into(), "0123456789ABCDEF".into()),
            ("initial_compile_at".into(), query_compiled_at.into()),
        ]
        .into(),
    };
    let plan = NativePlanIdentity {
        plan_id: "7".into(),
        query: query.clone(),
        qualifiers: [("initial_compile_at".into(), "2020-01-01T10:00:01.000000000Z".into())].into(),
    };
    let query_id = query.definition_id(&source).unwrap();
    let plan_id = plan.definition_id(&source).unwrap();
    let failed = NativeIdentity::new("101").qualified("plan_id", "7").qualified("execution_type", "4");
    let cohort = NativeIdentity::new("query-store-execution-population").qualified("execution_type", "4");
    let references = StatementReferences {
        query: Some(NativeDefinitionReference { native: query.native(), definition_id: Some(query_id.clone()) }),
        plan: Some(NativeDefinitionReference { native: plan.native(), definition_id: Some(plan_id.clone()) }),
    };
    let rows = vec![
        TelemetryRecord::QueryDefinition(QueryDefinition {
            id: query_id.clone(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            identity: query,
            variant_family: None,
            context: Default::default(),
            context_available: true,
            source_text_bytes: None,
            sql,
        }),
        TelemetryRecord::PlanDefinition(PlanDefinition {
            id: plan_id,
            identity: plan,
            query_definition_id: Some(query_id),
            engine_version: None,
            native_properties: Default::default(),
            source_text_bytes: None,
            plan: missing(NotCollected),
        }),
        TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey { native: failed, references, cohort: Some(cohort) },
            executions: Counter::new(5),
            metrics: vec![RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 30.0)],
            page_server_reads: None,
            is_forced: None,
            first_execution_at: None,
            last_execution_at: None,
        }),
    ];
    let families = [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions, EvidenceFamily::QueryRuntime];
    ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:00:00Z", &families).await
}

const COMPILED: &str = "2020-01-01T10:00:00.000000000Z";

pub(in super::super) async fn hour(sequence: u64, sql: DefinitionPayload) -> EvidenceCapture {
    capture(sequence, sql, COMPILED).await
}

/// The incident as the collector saves it after each capture of the hour, the oldest first.
pub(in super::super) fn versions(captures: &[&NativeProjection<'_>]) -> Vec<DiagnosticEpisode> {
    let mut checkpoint = None;
    let mut versions = Vec::new();
    for original in captures {
        let references = (0..original.records().len()).map(|at| original.reference(at).unwrap()).collect::<Vec<_>>();
        let rows = original.records().iter().zip(&references);
        let rows = rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record });
        let TelemetryRecord::QueryRuntime(failed) = &original.records()[failure(original)].row().record else {
            panic!("a failed query")
        };
        let (hour, ledger) = failing_hour(failed.key.references.query_identity().unwrap());
        let rows = rows.collect::<Vec<_>>();
        let evidence = HeavyStatementEvidence::new(original.source(), original.original(), &rows, &hour).unwrap();
        let update = evidence.observe(checkpoint.as_ref(), &ledger, "2020-01-01T12:00:02Z").unwrap().unwrap();
        let [revision] = update.revisions.as_slice() else { panic!("one incident") };
        versions.push(revision.episode.clone());
        checkpoint = Some(update.checkpoint);
    }
    versions
}

fn failure(original: &NativeProjection<'_>) -> usize {
    let mut rows = original.records().iter();
    rows.position(|row| matches!(row.row().record, TelemetryRecord::QueryRuntime(_))).unwrap()
}

/// The SQL that the incident shows without an earlier answer.
fn shown(local: &[&NativeProjection<'_>], episode: &DiagnosticEpisode) -> Vec<DefinitionPayload> {
    texts(&answered(local, episode, &EarlierAnswers::default()))
}

#[tokio::test]
async fn the_statement_is_not_lost_in_later_versions_when_the_first_capture_of_the_hour_has_left() {
    let captures = [hour(1, text()).await, hour(2, text()).await, hour(3, text()).await];
    let [first, second, third] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second, &third]);
    assert!(versions.iter().all(|version| version.id == versions[0].id && version.first == versions[0].first));
    assert_eq!(shown(&[&first], &versions[0]), [text()]);
    assert_eq!(shown(&[&second], &versions[1]), [text()]);
    assert_eq!(shown(&[&third], &versions[2]), [text()]);
    // Nothing is left of the hour, so nothing can be said.
    assert!(shown(&[], &versions[2]).is_empty());
}

#[tokio::test]
async fn a_text_that_was_read_after_the_first_capture_of_the_hour_is_shown_from_the_next_version_on() {
    let captures = [hour(1, missing(NotCollected)).await, hour(2, text()).await, hour(3, text()).await];
    let [first, second, third] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second, &third]);
    assert!(shown(&[&first], &versions[0]).is_empty());
    // Whether the first capture is still here makes no difference.
    assert_eq!(shown(&[&first, &second], &versions[1]), [text()]);
    assert_eq!(shown(&[&second], &versions[1]), [text()]);
    assert_eq!(shown(&[&first, &third], &versions[2]), [text()]);
}

#[tokio::test]
async fn a_newer_capture_without_the_text_does_not_hide_the_one_that_has_it() {
    let captures = [hour(1, text()).await, hour(2, missing(NotInTime)).await];
    let [first, second] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second]);
    assert!(shown(&[&second], &versions[1]).is_empty());
    let opened = saved(answered(&[&first], &versions[0], &EarlierAnswers::default()), &versions[0]);
    assert_eq!(texts(&answered(&[&second], &versions[1], &opened)), [text()], "the answer before this one has it");
}

/// The answer to this version of the incident, from these originals and from what was said before.
pub(in super::super) fn answered(
    local: &[&NativeProjection<'_>],
    episode: &DiagnosticEpisode,
    earlier: &EarlierAnswers,
) -> JudgedExplanation {
    let explanations = IncidentExplanations::new(local)
        .after(EarlierAnalyses { answers: Some(earlier), ..EarlierAnalyses::default() });
    let (roster, checks) = (culprit_portable_roster::builtin_roster(), crate::analysis::Pipeline::builtin());
    explanations.for_hour_in(episode, &roster, &checks).and_then(|answered| answered.whole()).unwrap()
}

pub(in super::super) fn saved(answer: JudgedExplanation, episode: &DiagnosticEpisode) -> EarlierAnswers {
    let JudgedExplanation { explanation, verdict } = answer;
    let mut incident = crate::derived_diagnosis::tests::incident();
    incident.entry.episode_id = episode.id.clone();
    incident.entry.revision = episode.revision;
    incident.entry.reasons = explanation.limitations.into_iter().map(Into::into).collect();
    let claims = explanation.claims.into_iter().map(|(kind, claim)| DerivedClaim { kind, text: claim.into() });
    let case = DerivedCase::new(verdict, claims.collect(), explanation.participants);
    incident.case = DerivedCase { machines: explanation.machines, ..case };
    EarlierAnswers { kept: vec![incident], ..EarlierAnswers::default() }
}

fn texts(answer: &JudgedExplanation) -> Vec<DefinitionPayload> {
    let failed = answer.explanation.participants.entries.as_slice();
    assert!(failed.len() < 2, "one failed statement: {failed:?}");
    let known = failed.iter().flat_map(|failed| &failed.statements).map(|known| known.statement().sql.clone());
    known.filter(DefinitionPayload::is_available).collect()
}

#[tokio::test]
async fn a_text_that_only_a_capture_in_the_middle_had_stays_whatever_else_is_still_here() {
    let captures = [hour(1, missing(NotCollected)).await, hour(2, text()).await, hour(3, missing(NotInTime)).await];
    let [first, second, third] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second, &third]);
    let nothing = EarlierAnswers::default();
    let opened = saved(answered(&[&first], &versions[0], &nothing), &versions[0]);
    let read = answered(&[&first, &second], &versions[1], &opened);
    assert_eq!(texts(&read), [text()]);
    let read = saved(read, &versions[1]);
    let gone = culprit_model::message!("view.synthesis.limit.earlier_answer");
    let locals: [(&[&NativeProjection<'_>], bool); 4] =
        [(&[&first, &third], false), (&[&third], true), (&[&first], true), (&[], true)];
    for (local, is_original_gone) in locals {
        assert!(texts(&answered(local, &versions[2], &nothing)).is_empty(), "the incident no longer links to it");
        let next = answered(local, &versions[2], &read);
        assert_eq!(texts(&next), [text()], "{} originals", local.len());
        assert_eq!(next.explanation.limitations.contains(&gone), is_original_gone);
        // And it goes on like that.
        assert_eq!(texts(&answered(local, &later(&versions[2]), &saved(next, &versions[2]))), [text()]);
    }
}

/// One earlier answer, and everything that can have become of the capture that had the text. Both cases stand side by
/// side, so that nobody joins them again: what was established while the capture could be read stays, and what rests on
/// a capture that can't be right goes.
#[tokio::test]
async fn an_earlier_answer_outlives_the_loss_of_its_capture_and_not_what_was_wrong_in_it() {
    let replaced = hour(2, missing(NotInTime)).await.with_another_manifest();
    let captures = [hour(1, missing(NotCollected)).await, hour(2, text()).await, replaced];
    let [first, second, replaced] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second]);
    let read = answered(&[&first, &second], &versions[1], &EarlierAnswers::default());
    assert_eq!(texts(&read), [text()]);
    let (read, next) = (saved(read, &versions[1]), later(&versions[1]));
    let (then, now) = (second.original(), replaced.original());
    assert!(then.capture == now.capture && then.manifest_sha256 != now.manifest_sha256, "a damaged file");

    let (roster, checks) = (culprit_portable_roster::builtin_roster(), crate::analysis::Pipeline::builtin());
    let explained =
        |local: &[&NativeProjection<'_>], by_reader: &[RefusedOriginal], refused: Option<DeliveryProblem>| {
            let explanations = IncidentExplanations::new(local)
                .with_refused(by_reader)
                .after(EarlierAnalyses { answers: Some(&read), ..EarlierAnalyses::default() });
            let refused = refused.map(|problem| [(then.capture.clone(), problem.error())].into());
            let explanations = explanations.refusing(refused.unwrap_or_default());
            explanations.for_hour_in(&next, &roster, &checks).unwrap().explained
        };
    let gone = culprit_model::message!("view.synthesis.limit.earlier_answer");
    let not_taken_over = CasePart::EarlierAnswer.missing(&DeliveryProblem::Integrity.error());
    let limits = |answer: &JudgedExplanation| {
        [&gone, &not_taken_over].map(|limit| answer.explanation.limitations.contains(limit))
    };

    // Whoever read it for the analysis can have refused it already. Then it isn't among the originals.
    let by_reader = |why, is_intact| [RefusedOriginal { capture: then.clone(), why, is_intact, machines_at: None }];
    let damaged = by_reader(OutboxProblem::Integrity.error(), false);
    let contradicts = by_reader(DeliveryProblem::Integrity.error(), true);

    // Nobody can read it any more, or not in this version.
    let lost: [(&[&NativeProjection<'_>], &[RefusedOriginal], _); 4] = [
        (&[&first], &[], None),
        (&[&first, &replaced], &[], None),
        (&[&first], &damaged, None),
        (&[&first, &second], &[], Some(DeliveryProblem::UnsupportedSchema)),
    ];
    for (local, by_reader, refused) in lost {
        let answer = explained(local, by_reader, refused);
        assert_eq!((texts(&answer), limits(&answer)), (vec![text()], [true, false]), "{by_reader:?} {refused:?}");
    }
    // It is the one that was read then, and what it says can't be right.
    let wrong: [(&[&NativeProjection<'_>], &[RefusedOriginal], _); 2] =
        [(&[&first], &contradicts, None), (&[&first, &second], &[], Some(DeliveryProblem::Integrity))];
    for (local, by_reader, refused) in wrong {
        let answer = explained(local, by_reader, refused);
        assert_eq!((texts(&answer), limits(&answer)), (vec![], [false, true]), "{by_reader:?} {refused:?}");
    }
}

/// The next version of an incident that didn't change.
pub(in super::super) fn later(episode: &DiagnosticEpisode) -> DiagnosticEpisode {
    let mut next = episode.clone();
    next.revision = next.revision.checked_next().unwrap();
    next
}

#[tokio::test]
async fn an_answer_that_was_not_kept_is_missed_in_the_next_ones() {
    let captures = [hour(1, missing(NotCollected)).await, hour(2, missing(NotInTime)).await];
    let [first, second] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second]);
    let limit = culprit_model::message!("view.synthesis.limit.earlier_answer_not_kept");
    let local = [&first, &second];
    let of_another = EarlierAnswers { not_kept: vec!["another incident".into()], ..EarlierAnswers::default() };
    assert!(!answered(&local, &versions[1], &of_another).explanation.limitations.contains(&limit));
    let not_kept = EarlierAnswers { not_kept: vec![versions[1].id.clone()], ..EarlierAnswers::default() };
    let missed = answered(&local, &versions[1], &not_kept);
    assert!(missed.explanation.limitations.contains(&limit));
    let next = answered(&[&second], &later(&versions[1]), &saved(missed, &versions[1]));
    assert!(next.explanation.limitations.contains(&limit));
}

/// An incident can name a row that its capture never had. Nobody but the check of its links would notice.
#[tokio::test]
async fn a_link_to_a_row_that_its_capture_never_had_is_refused() {
    let captures = [hour(1, text()).await, hour(2, text()).await];
    let [first, second] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let local = [&first, &second];
    let explanations = IncidentExplanations::new(&local);
    let mut episode = versions(&local).remove(1);
    let checked = |episode: &DiagnosticEpisode| {
        let links = RevisionEvidence::episode_links(episode).unwrap();
        links.into_iter().try_for_each(|link| explanations.validate_link(episode, link))
    };
    checked(&episode).unwrap();
    // Every link to the row says the same. Two that contradict each other would be refused without the capture.
    episode.latest.row_ordinal = 100;
    let unknown = episode.latest.clone();
    let Some(DiagnosticReport::OriginalObservation { observation, .. }) = &mut episode.report else {
        panic!("the row that it is about")
    };
    *observation = unknown;
    assert!(RevisionEvidence::episode_links(&episode).is_ok());
    assert_eq!(checked(&episode).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
}

/// Query Store can give the same query ID to another query. The key of the runtime row looks the same then.
#[tokio::test]
async fn the_same_query_id_with_another_compilation_never_supplies_the_statement() {
    let first = hour(1, text()).await;
    let other = capture(2, text(), "2020-01-01T10:30:00.000000000Z").await;
    let (first, other) = (first.verified_original().unwrap(), other.verified_original().unwrap());
    let mut episode = versions(&[&first]).remove(0);
    assert_eq!(shown(&[&first, &other], &episode), [text()]);
    episode.latest = other.reference(failure(&other)).unwrap();
    assert_eq!(episode.latest.native_key, episode.first.native_key);
    let latest = episode.latest.clone();
    let Some(DiagnosticReport::OriginalObservation { observation, .. }) = &mut episode.report else {
        panic!("the row that it is about")
    };
    *observation = latest;
    assert!(shown(&[&first, &other], &episode).is_empty());
}

/// A request can go on to its next statement. What it runs later isn't what it ran when the incident began. Only if nobody
/// can use the poll that opened the incident does a later one tell of it, and then the answer says from when it is.
#[tokio::test]
async fn a_later_poll_of_the_same_request_supplies_the_statement_only_if_the_first_one_is_gone() {
    use culprit_protocol::{ActivityCondition, collector_fleet::ActivityPolicy};
    let poll = |sequence, at| async move {
        let (mut source, rows) = captures::blocking_context();
        source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
        ReadOnlyFixture::capture_selected(source, rows, sequence, at, &[EvidenceFamily::ActivityObservations]).await
    };
    let captures = [poll(1, "2020-01-01T12:00:01Z").await, poll(2, "2020-01-01T12:00:03Z").await];
    let [first, later] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let TelemetryRecord::Activity(actor) = &first.records()[0].row().record else { panic!("a request") };
    let mut episode = DiagnosticEpisode::start(
        first.source().diagnostic_scope().unwrap(),
        crate::telemetry::DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
        first.reference(0).unwrap(),
    )
    .unwrap();
    episode.latest = later.reference(0).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let told = |local: &[&NativeProjection<'_>]| {
        IncidentExplanations::new(local).for_episode_in(&episode, &roster).unwrap().explanation
    };
    let late = |said: &IncidentExplanation| {
        let late = message!("view.case.limit.begins_later", at = MessageValue::Timestamp(String::new()));
        said.limitations.iter().any(|limitation| limitation.restates(&late))
    };
    let both = told(&[&first, &later]);
    assert!(!both.participants.is_empty() && !late(&both));
    assert!(both.participants.evidence().all(|receipt| receipt.capture == episode.first.capture));
    let alone = told(&[&later]);
    assert!(!alone.participants.is_empty() && late(&alone));
    assert!(alone.participants.evidence().all(|receipt| receipt.capture == episode.latest.capture));
}

/// An analysis without room for all of its incidents saves the first ones.
#[test]
fn the_worst_incident_comes_first_and_then_the_one_that_was_seen_last() {
    let incident = |id: &str, score, last_seen: &str| {
        let mut incident = crate::derived_diagnosis::tests::incident();
        incident.entry.episode_id = id.into();
        incident.entry.last_seen_at = culprit_model::UtcInstant::parse(last_seen).unwrap();
        incident.case.impact.score = score;
        incident
    };
    let ordered = super::worst_first(vec![
        incident("small", 10.0, "2026-10-01T12:00:00Z"),
        incident("earlier", 40.0, "2026-10-01T10:00:00Z"),
        incident("later", 40.0, "2026-10-01T11:00:00Z"),
        incident("worst", 90.0, "2026-10-01T09:00:00Z"),
    ]);
    assert_eq!(
        ordered.iter().map(|one| one.entry.episode_id.as_str()).collect::<Vec<_>>(),
        ["worst", "later", "earlier", "small"]
    );
}
