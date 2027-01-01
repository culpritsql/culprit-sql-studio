use super::*;
use crate::capture_fixtures::diagnostic_originals::DiagnosticOriginalCase as Case;
use crate::capture_fixtures::diagnostic_originals::diagnostic_original_evidence;
use crate::capture_fixtures::own_reports;
use culprit_core::evidence::EvidenceCapture;
use culprit_model::plan::digest;
use culprit_model::{derived_diagnosis::DerivedAttributionStatus, i18n::Message, t, time::SourceContinuity};
use culprit_protocol::SourcePartition;
use std::iter;

fn observe_all(capture: &EvidenceCapture, at: &str) -> Vec<DiagnosticEpisode> {
    let original = capture.verified_original().unwrap();
    let references =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], at)
        .unwrap()
        .revisions
        .into_iter()
        .map(|revision| revision.episode.finish_original_observation_planning().unwrap())
        .collect()
}

async fn history_many(episodes: Vec<DiagnosticEpisode>, sequence: u64) -> EvidenceCapture {
    assert!(!episodes.is_empty());
    let revisions = episodes
        .into_iter()
        .map(|episode| DiagnosticRevision::between(None, episode, "2020-01-01T12:00:20Z").unwrap().unwrap())
        .collect::<Vec<_>>();
    let first = &revisions[0];
    let parent = first.episode.latest.capture_ref();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: first.episode.scope.target.clone(),
        input: parent.clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: revisions
            .iter()
            .map(|revision| revision.episode.clone())
            .filter(DiagnosticEpisode::retained_in_checkpoint)
            .collect(),
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    assert!(checkpoint.is_valid());
    let source = CollectionDescription {
        target: first.episode.scope.target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent,
            step_id: digest(b"retained-failures-gold-step"),
            analyzed_at: first.analyzed_at.clone(),
            records: revisions.len() as u32,
            checkpoint_records: 1,
            scope_bindings: [(first.episode.scope.binding_key().unwrap(), first.episode.scope.clone())].into(),
        }),
    };
    let mut records = revisions
        .into_iter()
        .map(|revision| {
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                DIAGNOSTICS_SOURCE,
                revision.id.clone(),
                culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
            ))
        })
        .collect::<Vec<_>>();
    records.push(TelemetryRecord::DiagnosticCheckpoint(checkpoint));
    retained(source, records, sequence).await
}

/// The report explains what failed. The incident adds when, because a failure like this is over at once, and the database
/// if it's about a whole server.
fn told_with_its_time(incident: &DerivedIncident, explained: &str, database: Option<&str>) -> String {
    let moments = incident.entry.moments.as_ref().expect("a failure of one moment");
    let when = culprit_checks::moments::happened(moments);
    let place = database.map(|name| format!("It happened in database {name}."));
    let sentences: Vec<_> =
        iter::once(explained.to_owned()).chain(place).chain(when.iter().map(Message::render)).collect();
    sentences.join("\n\n")
}

#[tokio::test]
async fn retained_oom_originals_project_memory_failure_mechanisms_to_gold_without_inventing_participants() {
    for (sequence, case) in [(940_001, Case::Memory), (940_003, Case::MemoryPool)] {
        let (source, records) = diagnostic_original_evidence(case);
        let basis = retained(source, records, sequence).await;
        let expected = own_reports::memory_failures::replayed(&basis).report;
        let expected = own_reports::memory_failures::only(&expected);
        let episodes = observe_all(&basis, "2020-01-01T12:00:02Z");
        assert_eq!(episodes.len(), 1, "both rows are of the same moment");
        let revisions = history_many(episodes, sequence + 1).await;

        let output = project(&[&revisions, &basis], vec![]).unwrap();
        output.validate().unwrap();
        assert_eq!(output.incidents.len(), 1);
        for incident in &output.incidents {
            let told = [
                incident.victim_summary.as_str(),
                &incident.claimed(),
                &incident.developer_action,
                &incident.verification,
            ];
            let reported: Vec<_> = expected
                .entries
                .iter()
                .map(|entry| {
                    let explained = told_with_its_time(incident, entry.explanation.as_str(), None);
                    [entry.title.as_str(), &explained, entry.investigation.as_str(), entry.verify.as_str()]
                        .map(str::to_owned)
                })
                .collect();
            assert!(reported.iter().any(|entry| *entry == told), "{told:#?} isn't one of {reported:#?}");
            let names_pool = incident.claimed().contains("in the elastic pool fixture-native-pool");
            assert_eq!(names_pool, case == Case::MemoryPool);
            assert!(incident.case.participants.is_empty());
            assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
            for limitation in &expected.limitations {
                assert!(incident.entry.reasons.contains(limitation), "missing OOM limitation: {limitation}");
            }
        }
    }
}

#[tokio::test]
async fn retained_native_failures_across_mssql_postgres_and_mysql_project_to_gold_without_false_timeout_or_ownership() {
    for (sequence, case, expected_count, names_the_failed, database) in [
        // Three entries of the same time with the same code.
        (941_010u64, Case::MysqlError, 1usize, false, None),
        (941_020u64, Case::PostgresFailure, 2usize, true, Some("affected-app")),
        (941_030u64, Case::MssqlExtendedEvent, 2usize, true, Some("native-context-only")),
        (941_040u64, Case::MssqlDatabaseExtendedEvent, 2usize, true, None),
    ] {
        let (source, records) = diagnostic_original_evidence(case);
        let basis = retained(source, records, sequence).await;
        let expected = crate::collected_resources::native_failures(&basis).unwrap().report;
        let episodes = observe_all(&basis, "2020-01-01T12:00:02Z");
        assert_eq!(episodes.len(), expected_count, "{case:?}");
        let revisions = history_many(episodes, sequence + 1).await;

        let output = project(&[&revisions, &basis], vec![]).unwrap();
        output.validate().unwrap();
        assert_eq!(output.incidents.len(), expected_count, "{case:?}");
        let serialized = serde_json::to_string(&output).unwrap();
        assert!(!serialized.contains("private-pg-log-canary"));
        assert!(!serialized.contains("private-xe-canary"));

        for incident in &output.incidents {
            // Only its graph says which databases took part in a deadlock of SQL Server.
            let database = database.filter(|_| incident.victim_summary != t!("native_logs.mssql.deadlock.title"));
            assert!(
                expected.entries.iter().any(|entry| {
                    incident.victim_summary == entry.title.as_str()
                        && incident.claimed() == told_with_its_time(incident, entry.explanation.as_str(), database)
                        && incident.developer_action == entry.investigation.as_str()
                        && incident.verification == entry.verify.as_str()
                }),
                "{case:?}: {} {}",
                incident.victim_summary,
                incident.claimed()
            );
            assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished, "{case:?}");
            assert!(incident.blames_no_statement(), "{case:?}");
            let others = incident.others();
            assert!(others.iter().all(|other| other.session_id().is_some()), "only a deadlock names another session");
            assert!(others.is_empty() || case == Case::PostgresFailure, "{case:?}: {others:?}");
            if names_the_failed {
                let mut victims = incident.case.participants.entries.iter().filter(|one| one.is_victim());
                let (Some(failed), None) = (victims.next(), victims.next()) else { panic!("{case:?}: {incident:?}") };
                let identified = failed.actor.as_ref().is_some_and(DerivedActor::is_identified);
                assert!(!identified, "no session generation is invented");
                if matches!(case, Case::MssqlExtendedEvent | Case::MssqlDatabaseExtendedEvent) {
                    let application = failed.client.as_ref().and_then(|client| client.application.as_deref());
                    assert_eq!(application, Some("native-client-label"));
                }
            } else {
                assert!(incident.case.participants.is_empty(), "{case:?}");
            }
            for limitation in &expected.limitations {
                assert!(incident.entry.reasons.contains(limitation), "{case:?}: missing {limitation}");
            }
        }
        if matches!(case, Case::MssqlExtendedEvent | Case::MssqlDatabaseExtendedEvent) {
            // A client that gave up once stays in the report and is no incident.
            let attention = t!("native_logs.mssql.attention.title");
            assert!(expected.entries.iter().any(|entry| entry.title.as_str() == attention));
            assert!(output.incidents.iter().all(|incident| incident.victim_summary != attention));
        }
    }

    let (routine_source, routine_records) = diagnostic_original_evidence(Case::MssqlRoutineError);
    let routine_basis = retained(routine_source, routine_records, 941_090).await;
    let routine_report = crate::collected_resources::native_failures(&routine_basis).unwrap().report;
    assert_eq!(routine_report.entries.len(), 2, "ordinary handled errors remain readable in retained diagnostics");
    assert!(observe_all(&routine_basis, "2020-01-01T12:00:02Z").is_empty(), "routine errors do not open incidents");
}

#[tokio::test]
async fn blank_native_event_text_cannot_name_who_failed_but_an_observed_client_keeps_its_exact_receipt() {
    use crate::capture_fixtures::MssqlFact;
    use culprit_core::facts::EngineFact;
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};

    let (source, mut records) = diagnostic_original_evidence(Case::MssqlExtendedEvent);
    for record in &mut records {
        let TelemetryRecord::Operational(point) = record else { panic!("native event fixture") };
        let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(event))) =
            &mut point.body
        else {
            panic!("native event fixture")
        };
        event.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        match event.position {
            0 => event.client.as_mut().unwrap().application = Some("  \t".into()),
            1 => {
                event.client = None;
                event.statement = DefinitionPayload::from_redacted_text(" \n".into());
            }
            2 => {} // A native client label without a statement is independent positive evidence.
            _ => panic!("unexpected event position"),
        }
    }
    let basis = retained(source, records, 941_060).await;
    let original = basis.verified_original().unwrap();
    let client_event = original.reference(2).unwrap();
    let revisions = history_many(observe_all(&basis, "2020-01-01T12:00:02Z"), 941_061).await;
    let output = project(&[&revisions, &basis], vec![]).unwrap();
    output.validate().unwrap();
    assert_eq!(output.incidents.len(), 2, "the client that gave up once has none");
    let mut named = output.incidents.iter().flat_map(|incident| &incident.case.participants.entries);
    let failed = named.next().expect("the labelled client is still observed");
    assert!(named.next().is_none(), "blank event labels and statements cannot identify who failed");
    assert_eq!(failed.receipts().collect::<Vec<_>>(), [&client_event]);
    assert!(failed.sql().is_none());
    assert_eq!(failed.client.as_ref().unwrap().application.as_deref(), Some("native-client-label"));
}
