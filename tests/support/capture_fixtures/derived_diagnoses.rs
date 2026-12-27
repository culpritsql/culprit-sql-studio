//! Controlled derived outputs consume the existing original revision corpus, not invented native observations.
use super::{CollectionDescription, DiagnosticRevision, ExportedRecord, SourceObservation, TelemetryRecord};
use crate::capture_fixtures::{
    analyses_of_a_revision::{self, Case, Shown},
    diagnostics::{diagnostic_evidence, diagnostic_evidence_cases},
    fixture,
};
use culprit_core::{
    ChangeEvent, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident,
    evidence::{EvidenceCapture, NativeRange},
    finding::Finding,
};
use culprit_evidence::reader_contract::archive::{ArchiveDomain, ArchivedRow};
use culprit_model::{ComponentVersion, UtcInstant, outlook::Outlook};
use culprit_model::{
    Counter, DatabaseIdentity, NativeIdentity, Severity,
    analysis_provenance::AnalysisOrigin,
    cause::{CauseId, CauseIdentity, CauseSubject, SubjectId},
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedGuidance, DerivedInputRole,
        DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap, DerivedParticipantRole, DerivedWaitBasis,
    },
    events::{EventKind, EventSource},
    finding::{Actionability, Category, Confidence, Impact, Subject, SubjectKind, VerificationBasis},
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionTarget, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle,
    TelemetryStream, collector_fleet::DiagnosticAnalysisIssue, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE,
};
use culprit_protocol::{
    IncidentDatabaseSelector,
    derived_diagnosis::{
        CaseVerdict, DerivedCase, DerivedConfidence, DerivedDiagnosisDescription, DerivedImpact, DerivedInputReference,
        participants::{
            DerivedActor, DerivedParticipant, DerivedParticipants, DerivedStatement, DerivedWaitBlocker,
            DerivedWaitEdge, DerivedWaitResource, DerivedWhen,
        },
    },
};

const AT: &str = "2020-01-01T12:00:00Z";
/// The row that the incident waits for. The database, the object and the table are names. The hash is made of the row's key.
pub const LOCKED_ROW: &str = "KEY: 5:72057594043432960";
pub const LOCKED_TABLE: &str = "dbo.orders";
pub const HASH_OF_THE_ROW: &str = "8194443284a0";

pub fn derived_diagnosis_output(shared: bool, partial: bool) -> (CollectionDescription, DerivedDiagnosis) {
    let (source, records) = diagnostic_evidence_cases().remove(if shared { 2 } else { 0 });
    from_history(source, records, partial)
}

pub fn unresolved_derived_diagnosis_output() -> (CollectionDescription, DerivedDiagnosis) {
    let (source, records) = crate::capture_fixtures::incident_history::incident_history_evidence(
        crate::capture_fixtures::incident_history::IncidentHistoryCase::Prefix,
    );
    from_history(source, records, false)
}

/// A judged read is identified by its source and end time. Reanalyzing it keeps both.
fn read_at_noon(day: u32, start: usize) -> (String, String) {
    let second = |second: usize| format!("2020-01-{day:02}T12:00:{second:02}Z");
    (second(start), second(start + 1))
}

/// Warehouse-query controls over the existing diagnostic corpus. Deliberate conflicting derived rows
/// test logical query refusal; they are never evidence of a native incident or authenticated input.
#[derive(Clone, Copy)]
pub enum FirstObservationCase {
    Original,
    LaterActive,
    ConflictingClock,
    ConflictingReference,
}
pub fn first_observation_evidence(
    shared: bool,
    case: FirstObservationCase,
) -> (CollectionDescription, DerivedDiagnosis) {
    let (source, mut records) = diagnostic_evidence_cases().remove(if shared { 2 } else { 0 });
    if matches!(case, FirstObservationCase::LaterActive) {
        to_second_revision(&mut records);
    }
    let (mut derived_source, mut output) = from_history(source, records, false);
    if shared {
        output.description.display.connection_alias = "Shared first-observation control".into();
    }
    match case {
        FirstObservationCase::ConflictingClock => {
            let recorded = &mut output.incidents[0].entry.recorded_at;
            let later = recorded.datetime().checked_add_signed(chrono::Duration::days(7)).unwrap();
            *recorded = culprit_model::UtcInstant::try_from(later.to_rfc3339()).unwrap();
        }
        FirstObservationCase::ConflictingReference => {
            let incident = &mut output.incidents[0];
            let previous = incident.revision_reference.capture_ref();
            incident.revision_reference.manifest_sha256 =
                digest(b"deliberately conflicting original revision receipt").into();
            incident.entry.original = Some(incident.revision_reference.clone());
            let next = incident.revision_reference.capture_ref();
            let input = output.description.inputs.iter_mut().find(|input| input.capture == previous).unwrap();
            input.capture = next;
        }
        FirstObservationCase::LaterActive | FirstObservationCase::Original => {}
    }
    seal(&mut derived_source, &mut output);
    (derived_source, output)
}

/// Turns the first recorded revision of an incident into the one that followed.
fn to_second_revision(records: &mut [TelemetryRecord]) {
    let TelemetryRecord::Operational(row) = &mut records[0] else { unreachable!() };
    let culprit_core::ObservationBody::DiagnosticRevision(previous) = &row.body else { unreachable!() };
    let mut next = previous.episode.clone();
    next.analysis = DiagnosticAnalysisStatus::Deferred;
    next.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    let next =
        DiagnosticRevision::between(Some(&previous.episode), next, previous.analyzed_at.as_str()).unwrap().unwrap();
    assert_eq!(next.episode.lifecycle, DiagnosticLifecycle::Active);
    row.key = next.id.clone();
    let episode = next.episode.clone();
    row.body = culprit_core::ObservationBody::DiagnosticRevision(Box::new(next));
    let Some(TelemetryRecord::DiagnosticCheckpoint(checkpoint)) = records.get_mut(1) else { unreachable!() };
    checkpoint.episodes = vec![episode];
    checkpoint.id = checkpoint.expected_id().unwrap();
    assert!(checkpoint.is_valid());
}

/// The diagnosis by whose label a warehouse query finds this database.
pub fn labeled_diagnosis(target: CollectionTarget, label: &str) -> (CollectionDescription, DerivedDiagnosis) {
    let (source, records) = diagnostic_evidence(target);
    let (mut source, mut output) = from_history(source, records, false);
    output.description.display.connection_alias = label.into();
    seal(&mut source, &mut output);
    (source, output)
}

/// The stored analyses of a case, in a database of their own that is found by the returned label. `current` stands for
/// the rules that the installed views regard as their own.
pub fn analyses_of_a_revision(
    case: &Case,
    current: &DerivedDiagnosisDescription,
) -> (String, Vec<(CollectionDescription, DerivedDiagnosis)>) {
    let label = format!("Analyses: {}", case.name);
    let analyses = case.saved.iter().map(|saved| {
        let database = DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            &format!("analyses of a revision, {}", case.name),
            "private-diagnostic-host.internal",
            54339,
            None,
        );
        let (source, mut records) = diagnostic_evidence(database.into());
        match saved.revision {
            1 => {}
            2 => to_second_revision(&mut records),
            other => panic!("no original of revision {other}"),
        }
        let (mut source, mut output) = from_history(source, records, false);
        let description = &mut output.description;
        description.display.connection_alias.clone_from(&label);
        description.analyzer = current.analyzer.clone();
        description.rules_version = rules_version(saved.rules, current);
        description.recorded_at = recorded_on(saved.day).to_rfc3339();
        seal(&mut source, &mut output);
        (source, output)
    });
    let analyses = analyses.collect();
    (label, analyses)
}

/// The rules of a case as they are stored.
pub fn rules_version(rules: &str, current: &DerivedDiagnosisDescription) -> String {
    if rules == analyses_of_a_revision::CURRENT { current.rules_version.clone() } else { rules.to_owned() }
}

/// The other rules that analyzed a shown revision, in alphabetical order.
pub fn hidden_rules(case: &Case, shown: &Shown) -> String {
    let others = case.saved.iter().filter(|saved| saved.revision == shown.revision && saved.rules != shown.rules);
    let others = others.map(|saved| saved.rules).collect::<std::collections::BTreeSet<_>>();
    others.into_iter().collect::<Vec<_>>().join(",")
}

/// When the analyses of a case that were made on this day were recorded.
pub fn recorded_on(day: i64) -> chrono::DateTime<chrono::Utc> {
    culprit_model::parse_utc_instant("2020-01-01T12:01:00Z").unwrap() + chrono::Duration::days(day)
}

/// The hours of one day in which the same finding was made. The collector read both only at noon of the next day.
pub const HOURS_READ_LATE: [u32; 2] = [6, 23];

/// When the polls saw the incident that the analysis of the last of these hours also tells about.
const INCIDENT_SEEN: [&str; 2] = ["2020-01-01T05:00:00Z", "2020-01-01T09:00:00Z"];

/// A window in hours since the start of that day, how many of these hours belong to it, and whether the incident does.
pub const WINDOWS_WITH_HOURS: [([u32; 2], u64, bool); 8] = [
    ([5, 6], 0, true),
    ([6, 7], 1, true),
    ([7, 8], 0, true),
    ([23, 24], 1, false),
    ([24, 25], 0, false),
    ([36, 37], 0, false),
    ([0, 24], 2, true),
    ([0, 48], 2, true),
];

/// The analyses of [`HOURS_READ_LATE`], in a database of their own that is found by the returned label.
pub fn hours_read_late(
    current: &DerivedDiagnosisDescription,
) -> (&'static str, [(CollectionDescription, DerivedDiagnosis); 2]) {
    const LABEL: &str = "Hours read late";
    let analyses = std::array::from_fn(|index| {
        let hour = HOURS_READ_LATE[index];
        let mssql = culprit_portable_roster::engine_ids::MSSQL;
        let database =
            DatabaseIdentity::server(mssql, "hours read late", "private-diagnostic-host.internal", 54339, None);
        let (source, records) = diagnostic_evidence(database.into());
        let (mut source, mut output) = from_history(source, records, false);
        let description = &mut output.description;
        description.display.connection_alias = LABEL.into();
        description.analyzer = current.analyzer.clone();
        description.rules_version.clone_from(&current.rules_version);
        let time = crate::capture_fixtures::window::window(hour, hour + 1);
        (description.observed_from, description.observed_until) = (time.from, time.until);
        (description.judged_read_from, description.judged_read_until) = read_at_noon(2, index);
        description.recorded_at = crate::capture_fixtures::window::window(36, 37).until;
        // Two analyses of the same captures would be one.
        let mut own = description.inputs[0].clone();
        own.capture.capture.observation_id = format!("hour-{hour}");
        own.role = DerivedInputRole::Observation;
        description.inputs.push(own);
        output.incidents.retain(|_| hour == 23);
        for incident in &mut output.incidents {
            let [first, last] = INCIDENT_SEEN.map(|at| UtcInstant::parse(at).unwrap());
            let entry = &mut incident.entry;
            (entry.first_seen_at, entry.last_seen_at, entry.recorded_at) = (first, last.clone(), last);
        }
        output.description.counts = output.counts().unwrap();
        seal(&mut source, &mut output);
        (source, output)
    });
    (LABEL, analyses)
}

fn seal(source: &mut CollectionDescription, output: &mut DerivedDiagnosis) {
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    for incident in &mut output.incidents {
        incident.analysis_id = output.description.analysis_id.clone();
        incident.display = output.description.display.clone();
    }
    for finding in &mut output.findings {
        finding.analysis_id = output.description.analysis_id.clone();
        finding.display = output.description.display.clone();
    }
    for change in &mut output.changes {
        change.analysis_id = output.description.analysis_id.clone();
        change.display = output.description.display.clone();
    }
    output.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
}

fn from_history(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    partial: bool,
) -> (CollectionDescription, DerivedDiagnosis) {
    let roster = culprit_portable_roster::builtin_roster();
    let record = records.into_iter().find(|row| matches!(row, TelemetryRecord::Operational(_))).unwrap();
    let TelemetryRecord::Operational(original) = &record else { unreachable!() };
    let culprit_core::ObservationBody::DiagnosticRevision(revision) = &original.body else { unreachable!() };
    let mut capture = fixture().0.capture;
    capture.observation_id = format!("controlled-gold-revision-{}", source.target.telemetry_id().unwrap());
    capture.revision.as_mut().unwrap().sequence = "2".into();
    let exported =
        ExportedRecord::new_in(&source, &capture, record.clone(), roster.require(&source.target.engine()).unwrap())
            .unwrap();
    let revision_reference =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"controlled diagnosis manifest"), &exported, 0).unwrap();
    let mut inputs = vec![DerivedInputReference {
        capture: revision_reference.capture_ref(),
        role: DerivedInputRole::Revision,
        catalog: None,
    }];
    for reference in &revision.inputs {
        if !inputs.iter().any(|input| input.capture == reference.capture_ref()) {
            inputs.push(DerivedInputReference {
                capture: reference.capture_ref(),
                role: DerivedInputRole::Observation,
                catalog: None,
            });
        }
    }
    let display = DerivedDisplayContext {
        connection_alias: "Orders production".into(),
        environment: Some("prod".into()),
        database_name: None,
    };
    let (judged_read_from, judged_read_until) = match revision.episode.revision.get() {
        1 => read_at_noon(1, 0),
        2 => read_at_noon(1, 30),
        3 => read_at_noon(1, 40),
        other => panic!("no read for revision {other}"),
    };
    let mut description = DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer: ComponentVersion::package("controlled-gold-analyzer", "1", None),
        rules_version: "controlled-rules-1".into(),
        language: "en".into(),
        display: display.clone(),
        recorded_at: "2020-01-01T12:01:00Z".into(),
        observed_from: AT.into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        judged_read_from,
        judged_read_until,
        inputs,
        origin: AnalysisOrigin::Collected,
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues: vec![],
        left_out: None,
        input_read_complete: !partial,
        counts: DerivedDiagnosisCounts { incidents: 1, findings: 1, changes: 1 },
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::Evaluated,
            changes: DerivedOutputCoverage::Evaluated,
        },
    };
    description.analysis_id = description.expected_analysis_id().unwrap();
    let database = source.target.database().map(IncidentDatabaseSelector::from_route).transpose().unwrap();
    let entry = culprit_checks::views::incident_history::explain(
        &[culprit_checks::views::incident_history::HistoryRevision { revision, original: Some(&revision_reference) }],
        culprit_protocol::reports::incident_history_report::IncidentHistoryProvenance::AuthenticatedCapture,
        true,
    )
    .unwrap()
    .entries
    .remove(0);
    let messages = culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages::for_entry(
        &entry,
        None,
        None,
        culprit_model::message!("view.synthesis.verify"),
    );
    let engine = source.target.engine();
    let suffered = DerivedStatement::new(DefinitionPayload::sql_with_grammar(
        "SELECT 'private-gold-canary'",
        roster.require(&engine).unwrap().grammar(),
    ));
    let mut participants = DerivedParticipants::default();
    let seen = || vec![revision.episode.first.clone()];
    let waiter = participants
        .add(DerivedParticipant::without_session(suffered, DerivedWhen::look(AT), None, revision.episode.first.clone()))
        .unwrap();
    // Nothing is known about it except its number.
    let holder = DerivedActor::WaitOwner(ActivityWaitOwner::Session { id: "61".into(), generation: None });
    let mut holder = DerivedParticipant::new(Some(holder), DerivedWhen::look(AT), [DerivedParticipantRole::Context]);
    holder.evidence = seen();
    let holder = participants.add(holder).unwrap();
    participants
        .connect(DerivedWaitEdge {
            waiter,
            blocker: DerivedWaitBlocker::Participant { id: holder },
            observed_at: AT.into(),
            wait_type: Some("LCK_M_U".into()),
            mode: Some("U".into()),
            held_mode: None,
            resource: Some(DerivedWaitResource::Identified {
                resource: ObservedWaitResource {
                    kind: WaitResourceKind::DataLock,
                    native: NativeIdentity::withheld(LOCKED_ROW, format!("{LOCKED_ROW} ({HASH_OF_THE_ROW})")),
                },
            }),
            object: Some(LOCKED_TABLE.into()),
            index: None,
            object_kind: None,
            being_changed: None,
            elapsed_ms: Some(Counter::new(900)),
            basis: DerivedWaitBasis::EngineReported,
            evidence: seen(),
        })
        .unwrap();
    let incident = DerivedIncident {
        analysis_id: description.analysis_id.clone(),
        engine,
        database: database.clone(),
        display: display.clone(),
        entry,
        original_interval: None,
        revision_reference,
        victim_summary: messages.victim_summary.render(),
        case: DerivedCase::new(unestablished(Confidence::Low), vec![], participants),
        earlier: None,
        developer_action: messages.developer_action.render(),
        verification: messages.verification.render(),
        messages,
    };
    let check = culprit_model::CheckId::parse("controlled").unwrap();
    let day = |day| UtcInstant::parse(&format!("2020-02-{day}T00:00:00Z")).unwrap();
    let outlook = Outlook::ReachesLimit {
        from: day("10"),
        until: day("14"),
        per_day: 1.5,
        used: 60.0,
        room: 128.0,
        watched_days: 14.0,
    };
    let finding = Finding {
        base: culprit_model::finding::Finding {
            id: culprit_model::FindingId::new(&check, "subject").unwrap(),
            check,
            category: Category::Queries,
            severity: Severity::Low,
            actionability: Actionability::Information,
            confidence: Confidence::High,
            title: "Original evidence retained".into(),
            summary: "This selected original is available for analysis".into(),
            subject: Subject { kind: SubjectKind::Database, name: "Selected database".into() },
            impact: Impact::default(),
            metrics: vec![],
            queries: vec![],
            fix: None,
            verify: vec!["Compare original references".into()],
            verification_basis: VerificationBasis::Rescan,
            caveats: vec!["A retained observation does not establish an exclusive cause".into()],
            last_seen: None,
            inactive: false,
            facts: culprit_core::FindingFacts {
                base: culprit_model::finding::FindingFacts { outlook: Some(outlook), ..Default::default() },
                ..Default::default()
            },
        },
    };
    let subject = SubjectId::of(&source.target.telemetry_id().unwrap(), &CauseSubject::Database).unwrap();
    let finding = DerivedFinding {
        identity: CauseIdentity { id: CauseId::of(&subject, finding.id.as_str()).unwrap(), subject },
        advice_engine: None,
        analysis_id: description.analysis_id.clone(),
        database: database.clone(),
        display: display.clone(),
        finding,
        inputs: vec![revision.episode.first.clone()],
        unlinked_inputs: None,
        case: DerivedCase::new(unestablished(Confidence::High), vec![], DerivedParticipants::default()),
        guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
    };
    let change = DerivedChange {
        analysis_id: description.analysis_id.clone(),
        database,
        display,
        change: ChangeEvent::new(EventKind::Mark, EventSource::Mark, "controlled-mark", AT, "Deployment marked"),
        inputs: vec![revision.episode.first.clone()],
    };
    let output =
        DerivedDiagnosis { description, incidents: vec![incident], findings: vec![finding], changes: vec![change] };
    output.validate().unwrap();
    let source = CollectionDescription {
        target: source.target,
        partition: source.partition,
        source: DERIVED_DIAGNOSIS_SOURCE.into(),
        observation: SourceObservation::DerivedDiagnosis(Box::new(output.description.clone())),
        continuity: SourceContinuity::Unverified,
    };
    (source, output)
}

/// Nobody knows who or what is responsible.
fn unestablished(level: Confidence) -> CaseVerdict {
    CaseVerdict {
        status: DerivedAttributionStatus::Unestablished,
        headline: None,
        confidence: DerivedConfidence { level, reasons: vec![] },
        impact: DerivedImpact { score: 0.0, waiting: None, shares: vec![], over_day: vec![] },
    }
}

pub fn derived_diagnosis_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    [(false, false), (false, true), (true, false)]
        .into_iter()
        .map(|(shared, partial)| {
            let (source, output) = derived_diagnosis_output(shared, partial);
            (source, output.into_records().collect())
        })
        .collect()
}

pub fn assert_derived_projection(values: &serde_json::Map<String, serde_json::Value>, record: &TelemetryRecord) {
    use serde_json::{Value, json};
    let details = values.get("Details").unwrap();
    assert_eq!(values["DetailState"], "retained");
    assert_eq!(values["DetailSha256"], digest(&serde_json::to_vec(details).unwrap()));
    assert_eq!(values["DefinitionPayloads"], json!([]), "redacted Gold SQL is directly retained, not a native payload");
    assert_eq!(details, &serde_json::to_value(record).unwrap()["data"]);
    assert!(!details.to_string().contains("private-gold-canary"));
    assert_eq!(values["ConnectionAlias"], "Orders production");
    assert!(values["DatabaseName"].is_null(), "native ownership never supplies an unapproved display name");
    match record {
        TelemetryRecord::DerivedIncident(row) => {
            assert_eq!(values["EpisodeId"], row.entry.episode_id);
            assert_eq!(values["VictimSummary"], row.victim_summary);
            assert_eq!(values["AttributionStatus"], "unestablished");
            assert_eq!(values["Participants"], json!(row.case.participants.entries));
            assert_eq!(values["WaitEdges"], json!(row.case.participants.edges));
            // Cases are matched by it, and only the operator reads this store.
            assert!(values["WaitEdges"].to_string().contains(HASH_OF_THE_ROW));
            assert_eq!(values["SharedWaits"], json!([]));
            assert_eq!(values["ResponsibleParts"], json!([]));
            assert_eq!(values["Lifecycle"], json!(row.entry.lifecycle));
            assert_eq!(values["EnrichmentStatus"], json!(row.entry.analysis));
            assert_eq!(values["OriginalReference"], json!(row.revision_reference));
            assert_eq!(values["OriginalScope"], json!(row.entry.scope));
            assert_eq!(values["OriginalIntervalFrom"], Value::Null);
            assert_eq!(values["OriginalIntervalUntil"], Value::Null);
        }
        TelemetryRecord::DerivedFinding(row) => {
            assert_eq!(values["FindingId"], row.finding.id.as_str());
            assert_eq!(values["CaseId"], row.identity.id.as_str());
            assert_eq!(values["SubjectId"], row.identity.subject.as_str());
            assert_eq!(values["Guidance"], "historical-requires-fresh-verification");
            assert_eq!(values["AttributionStatus"], json!(row.case.status));
            assert_eq!(values["Claims"], json!([]));
            assert_eq!(values["Outlook"], json!(row.finding.facts.outlook));
            assert_eq!(values["Outlook"]["kind"], "reaches-limit");
            assert_eq!(values["OriginalReferences"], json!(row.inputs));
        }
        TelemetryRecord::DerivedChange(row) => {
            assert_eq!(values["ChangeId"], row.change.id);
            assert_eq!(values["ChangedAt"], row.change.at);
            assert_eq!(values["Title"], row.change.title.text());
            assert_eq!(values["OriginalReferences"], json!(row.inputs));
        }
        _ => panic!("derived streams only"),
    }
}

/// The existing canonical Gold corpus with no emitted rows; successful evaluation and unavailable output differ
/// in their original header even though both physically contain three explicit zero-row batches.
pub fn empty_derived_diagnosis_output(unavailable: bool) -> (CollectionDescription, DerivedDiagnosis) {
    let (mut source, mut output) = derived_diagnosis_output(false, false);
    output.incidents.clear();
    output.findings.clear();
    output.changes.clear();
    output.description.counts = Default::default();
    if unavailable {
        output.description.output_coverage.findings =
            DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable };
        output.description.output_coverage.changes =
            DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::CatalogComparisonUnavailable };
    }
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    output.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
    (source, output)
}

pub fn assert_derived_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    let SourceObservation::DerivedDiagnosis(expected) = &source.observation else { panic!("Gold source only") };
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.source(), source);
    assert_eq!(capture.derived_description(), Some(expected.as_ref()));
    assert_eq!(capture.records().len(), records.len());
    assert_eq!(capture.derived_incidents().count(), expected.counts.incidents as usize);
    assert_eq!(capture.derived_findings().count(), expected.counts.findings as usize);
    assert_eq!(capture.derived_changes().count(), expected.counts.changes as usize);
    for record in records {
        let expected = ExportedRecord::new_in(
            source,
            capture.capture(),
            record.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        let actual = capture
            .records()
            .iter()
            .find(|row| row.row().record_id == expected.record_id && row.row().batch_id == expected.batch_id)
            .unwrap();
        assert_eq!(actual.row(), &expected);
    }
    for (stream, count) in [
        (TelemetryStream::DerivedIncidents, expected.counts.incidents),
        (TelemetryStream::DerivedFindings, expected.counts.findings),
        (TelemetryStream::DerivedChanges, expected.counts.changes),
    ] {
        assert_eq!(capture.captured_rows(stream), Some(count));
    }
    assert_eq!(capture.metrics().recovery_objects, 0, "retained Gold DTOs do not borrow native payloads");
    assert!(!serde_json::to_string(capture.records()).unwrap().contains("private-gold-canary"));
}

/// The rows that a synthesis wrote, as a reader returns them.
pub trait DerivedRows {
    fn derived_description(&self) -> Option<&DerivedDiagnosisDescription>;
    fn derived_incidents(&self) -> impl Iterator<Item = &DerivedIncident>;
    fn derived_findings(&self) -> impl Iterator<Item = &DerivedFinding>;
    fn derived_changes(&self) -> impl Iterator<Item = &DerivedChange>;
}

impl DerivedRows for EvidenceCapture {
    /// The header describes the synthesis, not which families this caller selected or read completely.
    fn derived_description(&self) -> Option<&DerivedDiagnosisDescription> {
        self.source().observation.envelope().diagnosis()
    }
    /// No row doesn't mean an evaluated, empty output. The read gaps and the header's coverage say that.
    fn derived_incidents(&self) -> impl Iterator<Item = &DerivedIncident> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Incident(row) => Some(row),
            _ => None,
        })
    }
    fn derived_findings(&self) -> impl Iterator<Item = &DerivedFinding> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Finding(row) => Some(row),
            _ => None,
        })
    }
    fn derived_changes(&self) -> impl Iterator<Item = &DerivedChange> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Change(row) => Some(row),
            _ => None,
        })
    }
}

#[cfg(test)]
mod first_observation_tests {
    use crate::capture_fixtures::derived_diagnoses::{FirstObservationCase, first_observation_evidence};
    use culprit_protocol::DiagnosticLifecycle;

    #[test]
    fn distinct_revisions_and_late_hours_have_distinct_reads_but_reanalysis_reuses_the_read() {
        use super::{analyses_of_a_revision, hours_read_late};
        use crate::capture_fixtures::analyses_of_a_revision::CASES;
        let (_, current) = first_observation_evidence(false, FirstObservationCase::Original);
        for case in CASES {
            let (_, analyses) = analyses_of_a_revision(case, &current.description);
            let reads = analyses.into_iter().map(|(_, output)| output.description.judged_read_until);
            assert_eq!(reads.collect::<std::collections::BTreeSet<_>>().len(), case.shown.len(), "{}", case.name);
        }
        let (_, [(_, first), (_, last)]) = hours_read_late(&current.description);
        assert!(first.description.judged_read_until < last.description.judged_read_until);
    }

    #[test]
    fn an_analysis_has_the_same_name_whatever_its_captures_hide_and_another_one_for_other_captures() {
        let (_, output) = first_observation_evidence(false, FirstObservationCase::Original);
        let description = output.description;
        let mut hides_another = description.clone();
        for input in &mut hides_another.inputs {
            input.capture.manifest_sha256 = culprit_model::plan::digest(b"another hidden value").into();
        }
        assert_ne!(hides_another.inputs, description.inputs);
        assert_eq!(hides_another.expected_analysis_id().unwrap(), description.analysis_id);
        let mut of_another = description.clone();
        of_another.inputs[0].capture.capture.observation_id.push('b');
        assert_ne!(of_another.expected_analysis_id().unwrap(), description.analysis_id);
    }

    #[test]
    fn later_active_head_uses_the_existing_original_episode_and_real_revision_transition() {
        for shared in [false, true] {
            let (_, first) = first_observation_evidence(shared, FirstObservationCase::Original);
            let (_, later) = first_observation_evidence(shared, FirstObservationCase::LaterActive);
            let first = &first.incidents[0];
            let later = &later.incidents[0];
            assert_eq!(first.entry.revision.get(), 1);
            assert_eq!(later.entry.revision.get(), 2);
            assert_eq!(later.entry.lifecycle, DiagnosticLifecycle::Active);
            assert_eq!(later.entry.previous_revision, Some(culprit_protocol::EpisodeRevision::FIRST));
            assert_eq!(later.entry.episode_id, first.entry.episode_id);
            assert_eq!(later.entry.scope_id, first.entry.scope_id);
            assert_eq!(later.entry.target_id, first.entry.target_id);
            assert_ne!(later.entry.revision_id, first.entry.revision_id);
            assert_ne!(later.revision_reference.native_key, first.revision_reference.native_key);
        }
    }
    #[test]
    fn deliberate_clock_and_receipt_conflicts_keep_the_first_revision_and_other_signature_inputs() {
        for case in [FirstObservationCase::ConflictingClock, FirstObservationCase::ConflictingReference] {
            let (_, first) = first_observation_evidence(false, FirstObservationCase::Original);
            let (_, conflict) = first_observation_evidence(false, case);
            let first = &first.incidents[0];
            let conflict = &conflict.incidents[0];
            assert_eq!(first.entry.revision, conflict.entry.revision);
            assert_eq!(first.entry.revision_id, conflict.entry.revision_id);
            assert_eq!(first.entry.episode_id, conflict.entry.episode_id);
            assert_eq!(first.entry.lifecycle, conflict.entry.lifecycle);
            match case {
                FirstObservationCase::ConflictingClock => {
                    assert_ne!(first.entry.recorded_at, conflict.entry.recorded_at);
                    assert_eq!(first.revision_reference, conflict.revision_reference);
                }
                FirstObservationCase::ConflictingReference => {
                    assert_eq!(first.entry.recorded_at, conflict.entry.recorded_at);
                    assert_ne!(first.revision_reference, conflict.revision_reference);
                }
                _ => unreachable!(),
            }
        }
    }
}
