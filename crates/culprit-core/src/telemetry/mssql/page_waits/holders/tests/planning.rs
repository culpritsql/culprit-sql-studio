use super::{Fixture, fixture, fixture_in_tempdb, fixture_of_a_server};
use crate::telemetry::EngineFocus;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, ActivitySessionContext, DiagnosticFocus, DiagnosticFocusPlan,
    ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord, plan_from_later_row,
};
use crate::telemetry::{CollectionDescription, PageWaitObservation, SnapshotDataset};
use culprit_model::error::Result;
use culprit_model::wait_resources::WaitResourceKind;
use culprit_model::{
    CaptureIdentity, CaptureRevision, MeasurementScope, NativeIdentity, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{identity::SessionLifecycle, plan::digest};
use culprit_mssql::{dataset::MssqlDataset, request_work::page_waits::PageWaitResolution};
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, collector_fleet::DiagnosticAnalysisIssue};
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SourcePartition};
mod incidents;
mod proofs;

struct Scenario {
    source: CollectionDescription,
    page_source: CollectionDescription,
    page: PageWaitObservation,
    page_ref: DiagnosticEvidenceRef,
    rows: Vec<ActivityObservation>,
    refs: Vec<DiagnosticEvidenceRef>,
}

impl Scenario {
    fn new() -> Self {
        Self::of(fixture())
    }

    /// The same after a poll of a whole server.
    fn of_a_server() -> Self {
        Self::of(fixture_of_a_server())
    }

    /// The task waits for a page of tempdb, which belongs to no database.
    fn in_tempdb() -> Self {
        Self::of(fixture_in_tempdb())
    }

    /// Nobody could look at the page, so nothing was checked again either.
    fn hiding_the_page(mut self, resolution: PageWaitResolution) -> Self {
        let page = &mut self.page;
        (page.resolution, page.target, page.read_once) = (resolution, None, None);
        (page.statement_identity, page.plan_identity, page.index_operations) = (None, None, None);
        (page.before_check, page.after_check) = (None, None);
        self.rebind_page();
        assert!(self.page.is_valid());
        self
    }

    fn of((focus, context, value): Fixture) -> Self {
        let mut page = *value.page.unwrap();
        page.observed_from = focus.task.observed_at.clone();
        page.observed_until = focus.original_observed_until.clone();
        page.task_wait = Some(focus.task.clone());
        page.before_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.3Z".into();
        page.after_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.7Z".into();
        if let Some(read) = &mut page.read_once {
            (read.wait_seen_at, read.observed_at) =
                (page.observed_from.clone(), page.after_check.as_ref().unwrap().observed_at.clone());
        }
        let mut original = focus.participant.original;
        original.wait.as_mut().unwrap().native_type = Some("CXCONSUMER".into());
        original.wait.as_mut().unwrap().identified_resources.clear();
        page.request = original.clone();
        let (scope, population) = match context.database_writable {
            Some(_) => (MeasurementScope::Database, ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers),
            None => (MeasurementScope::Server, ActivityPopulation::UserSessionsCurrentRequestsAndBlockers),
        };
        let source = CollectionDescription {
            target: focus.participant.target.clone(),
            partition: focus.participant.partition.clone(),
            source: focus.participant.source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
                epoch: focus.participant.epoch.clone(),
                database_writable: context.database_writable,
                observed_from: focus.participant.original_observed_at.clone(),
                at: focus.participant.original_observed_at,
                observed_until: "2026-11-13T09:59:59.1Z".into(),
                scope,
                population,
                native_rows: 1,
                counted: Default::default(),
                observations: 1,
                coverage: StateSourceCoverage::collected(focus.participant.source, 1),
            }),
        };
        let page_source = CollectionDescription {
            target: source.target.clone(),
            partition: source.partition.clone(),
            source: page.source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    observed_from: page.observed_from.clone(),
                    observed_until: page.observed_until.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::observed(page.source.clone(), 1, false)],
                },
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                    database_writable: context.database_writable,
                    original_activity: None,
                }),
            ),
        };
        let rows = vec![original];
        let refs = crate::telemetry::activity_frame::tests::references(&source, &rows);
        let mut value = Self { source, page_source, page, page_ref: focus.page, rows, refs };
        value.rebind_page();
        value
    }

    /// Another read for the same poll, so many seconds after the first one.
    fn read_at_second(second: u32, change: impl FnOnce(&mut PageWaitObservation)) -> Self {
        fn later<T: serde::Serialize + serde::de::DeserializeOwned>(read: &T, second: u32) -> T {
            let text = serde_json::to_string(read).unwrap();
            serde_json::from_str(&text.replace("T10:00:00.", &format!("T10:00:{second}."))).unwrap()
        }
        let mut read = Self::new();
        change(&mut read.page);
        (read.page, read.page_source) = (later(&read.page, second), later(&read.page_source, second));
        read.rebind_page_as(&format!("read of second {second}"));
        read
    }

    fn page_record(&self) -> TelemetryRecord {
        TelemetryRecord::Operational(crate::Observation::engine_sample(
            self.page.source.clone(),
            self.page.key().unwrap(),
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(self.page.clone()))),
        ))
    }

    fn rebind_page(&mut self) {
        self.rebind_page_as("original-task-page");
    }

    fn rebind_page_as(&mut self, observation_id: &str) {
        self.rebind_page_at(observation_id, 0);
    }

    fn rebind_page_at(&mut self, observation_id: &str, ordinal: u32) {
        let roster = culprit_portable_roster::builtin_roster();
        if let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                    original_activity,
                    ..
                })),
            ..
        } = &mut self.page_source.observation
            && let Some(reference) = self.refs.first()
        {
            *original_activity = Some(reference.capture_ref());
        }
        let capture = CaptureIdentity {
            observation_id: observation_id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-original-page-fixture".into(),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        };
        let row = self.page_record();
        let exported = ExportedRecord::new_in(
            &self.page_source,
            &capture,
            row,
            crate::test_support::engine(&roster, &self.page_source.target.engine()),
        )
        .unwrap();
        self.page_ref = DiagnosticEvidenceRef::from_export(
            &self.page_source,
            &digest(b"controlled original manifest"),
            &exported,
            ordinal,
        )
        .unwrap();
    }

    fn rebind_frame(&mut self) {
        self.refs = crate::telemetry::activity_frame::tests::references(&self.source, &self.rows);
    }
    fn frame(&self, complete: bool) -> ActivityFrameEvidence<'_> {
        let rows = crate::telemetry::activity_frame::tests::borrowed(&self.rows, &self.refs);
        ActivityFrameEvidence::new(&self.source, &rows, complete).unwrap()
    }
    fn plan(&self, complete: bool) -> Result<DiagnosticFocusPlan> {
        plan_from_later_row(&self.page_source, &self.page_record(), &self.page_ref, &self.frame(complete))
    }
}

#[test]
fn explicit_task_question_uses_both_original_receipts_without_creating_a_coordinator_wait_or_incident() {
    let scenario = Scenario::new();
    let DiagnosticFocusPlan::Ready(question) = scenario.plan(true).unwrap() else { panic!("qualified original task") };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders { focus })) =
        &*question
    else {
        panic!("native task question")
    };
    assert_eq!(focus.participant.parent, scenario.refs[0]);
    assert_eq!(focus.page, scenario.page_ref);
    assert_eq!(focus.task, scenario.page.task_wait.clone().unwrap());
    assert_eq!(focus.participant.original, scenario.rows[0]);
    assert_eq!(focus.participant.original.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
    assert_eq!(focus.task.wait_type, "PAGELATCH_EX");
    assert!(question.page_wait().is_none());
    assert!(focus.matches_activity_frame(&scenario.frame(true)));
    assert!(focus.matches_page(&scenario.page_source, &scenario.page, &scenario.page_ref));
}

#[test]
fn holder_session_authority_is_checked_against_every_original_mars_peer() {
    for lifecycle in [SessionLifecycle::Unknown, SessionLifecycle::Connecting, SessionLifecycle::PoolResetPrelogin] {
        let mut scenario = Scenario::new();
        let DiagnosticFocusPlan::Ready(question) = scenario.plan(true).unwrap() else { panic!("original holder") };
        let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders {
            mut focus,
        })) = *question
        else {
            panic!("holder question")
        };
        let mut peer = scenario.rows[0].clone();
        peer.key.request.as_mut().unwrap().id = "1".into();
        peer.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        scenario.rows.push(peer);
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } =
            &mut scenario.source.observation
        else {
            panic!("Activity")
        };
        native.native_rows = 2;
        native.observations = 2;
        native.coverage = StateSourceCoverage::collected(scenario.source.source.clone(), 2);
        scenario.rebind_frame();
        focus.participant.parent = scenario.refs[0].clone();
        let frame = scenario.frame(true);
        assert!(focus.participant.matches_parent(&scenario.source, &scenario.rows[0], &scenario.refs[0]));
        assert_eq!(frame.rows().count(), 2, "canonical raw peer remains retained");
        assert_eq!(focus.matches_activity_frame(&frame), lifecycle == SessionLifecycle::Unknown);
    }
}

#[test]
fn present_page_payload_digest_or_receipt_scope_mismatch_is_integrity_failure_even_when_key_stays_the_same() {
    for field in ["counter", "payload", "scope", "ordinal"] {
        let mut scenario = Scenario::new();
        match field {
            "counter" => {
                scenario.page.task_wait.as_mut().unwrap().wait_duration_ms = Some(culprit_model::Counter::new(1001))
            }
            "payload" => scenario.page_ref.payload_sha256 = digest(b"not-the-original-page").into(),
            "scope" => scenario.page_ref.source_scope_id = digest(b"another-scope"),
            _ => scenario.page_ref.row_ordinal = 1,
        }
        assert!(scenario.plan(true).is_err(), "{field}");
    }
}

#[test]
fn qualified_later_page_cannot_upgrade_unknown_original_member_role_or_partial_activity_read() {
    let scenario = Scenario::new();
    assert_eq!(
        scenario.plan(false).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable)
    );
    for field in ["owner", "role"] {
        let mut scenario = Scenario::new();
        match field {
            "owner" => scenario.source.partition = SourcePartition::Target,
            _ => {
                if let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut scenario.source.observation
                {
                    frame.database_writable = None;
                }
            }
        }
        scenario.rebind_frame();
        assert!(matches!(scenario.plan(true).unwrap(), DiagnosticFocusPlan::Unavailable(_)), "{field}");
    }
}

#[test]
fn different_original_generation_statement_native_member_epoch_or_postdated_frame_never_gets_task_authority() {
    for field in ["generation", "statement", "member", "epoch", "clock"] {
        let mut scenario = Scenario::new();
        match field {
            "generation" => scenario.rows[0].key.request.as_mut().unwrap().generation = "later-request".into(),
            "statement" => scenario.rows[0].statement_identity = Some(NativeIdentity::new("different-native-token")),
            "member" => {
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut scenario.source.partition {
                    member.native.id = "other-member".into();
                }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut scenario.source.partition {
                    *epoch = Some("another-native-epoch".into());
                }
                if let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut scenario.source.observation
                {
                    frame.epoch = Some("another-native-epoch".into());
                }
            }
            _ => {
                if let SourceObservation::Activity { snapshot: frame, header: None, scope: None } =
                    &mut scenario.source.observation
                {
                    frame.observed_from = "2026-11-13T10:02:00Z".into();
                    frame.at = frame.observed_from.clone();
                    frame.observed_until = "2026-11-13T10:02:00.1Z".into();
                }
            }
        }
        scenario.rebind_frame();
        assert!(!matches!(scenario.plan(true), Ok(DiagnosticFocusPlan::Ready(_))), "{field}");
    }
}

#[test]
fn io_tasks_and_absent_statement_binding_remain_distinct_from_an_admitted_holder_question() {
    let mut io = Scenario::new();
    io.page.resource.kind = WaitResourceKind::PageIo;
    let task = io.page.task_wait.as_mut().unwrap();
    task.wait_type = "PAGEIOLATCH_SH".into();
    task.resource = io.page.resource.clone();
    io.rebind_page();
    assert_eq!(io.plan(true).unwrap(), DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported));
    let mut missing = Scenario::new();
    missing.page.statement_identity = None;
    missing.page.plan_identity = None;
    missing.rebind_page();
    assert_eq!(
        missing.plan(true).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
            part: MissingIdentity::Statement
        })
    );
}

#[test]
fn original_page_role_is_native_context_and_cannot_be_filled_by_an_activity_or_holder_role() {
    let roster = culprit_portable_roster::builtin_roster();
    let scenario = Scenario::new();
    assert_eq!(scenario.page_source.snapshot_read_context().unwrap().database_writable, Some(true));
    for role in [None, Some(false)] {
        let mut changed = Scenario::new();
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                    database_writable,
                    ..
                })),
            ..
        } = &mut changed.page_source.observation
        else {
            panic!("typed native role")
        };
        *database_writable = role;
        changed.rebind_page();
        if role.is_none() {
            assert_eq!(
                changed.plan(true).unwrap(),
                DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable)
            );
        } else {
            assert_eq!(
                changed.plan(true).unwrap(),
                DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::SourceChanged),
                "well-formed native role changed after the original capture"
            );
        }
    }
    let mut generic = scenario.page_source.clone();
    generic.observation = SourceObservation::plain_snapshot(generic.observation.snapshot().unwrap().clone());
    assert!(!generic.observation.covers_request(), "a current page source requires its typed context");
    let row = TelemetryRecord::Operational(crate::Observation::sample(
        scenario.page.source.clone(),
        scenario.page.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            scenario.page.clone(),
        )))),
    ));
    assert!(
        ExportedRecord::new_in(
            &generic,
            &scenario.page_ref.capture,
            row,
            crate::test_support::engine(&roster, &generic.target.engine())
        )
        .is_err()
    );
}

#[test]
fn a_shared_page_header_cannot_borrow_the_application_databases_role_or_claim_a_complete_task_population() {
    let scenario = Scenario::new();
    let mut shared = scenario.page_source.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &shared.partition else {
        panic!("native member")
    };
    shared.target = CollectionTarget::Shared(member.clone());
    assert!(!shared.partition_is_consistent(), "application updateability is not shared-tempdb authority");
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                database_writable,
                original_activity,
                ..
            })),
        ..
    } = &mut shared.observation
    else {
        panic!()
    };
    *database_writable = None;
    *original_activity = None;
    assert!(shared.partition_is_consistent());
    assert_eq!(shared.snapshot_read_context().unwrap().database_writable, None);
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope { .. })),
    } = &mut shared.observation
    else {
        panic!()
    };
    snapshot.sources[0] = StateSourceCoverage::collected(snapshot.sources[0].source.clone(), 1);
    assert!(!shared.observation.covers_request(), "the bounded non-atomic task sample is never a full population");
}

#[test]
fn a_paired_page_cannot_replace_its_original_with_an_identical_native_actor_from_a_different_capture() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut scenario = Scenario::new();
    let DiagnosticFocusPlan::Ready(original_question) = scenario.plan(true).unwrap() else { panic!() };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders {
        focus: original_focus,
    })) = *original_question
    else {
        panic!()
    };
    let capture = CaptureIdentity {
        observation_id: "different-otherwise-identical-original-frame".into(),
        revision: Some(CaptureRevision {
            outbox_id: "another-authenticated-original".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    for (ordinal, (row, reference)) in scenario.rows.iter().zip(&mut scenario.refs).enumerate() {
        let exported = ExportedRecord::new_in(
            &scenario.source,
            &capture,
            TelemetryRecord::from(row.clone()),
            crate::test_support::engine(&roster, &scenario.source.target.engine()),
        )
        .unwrap();
        *reference = DiagnosticEvidenceRef::from_export(
            &scenario.source,
            &digest(b"different authentic original manifest"),
            &exported,
            ordinal as u32,
        )
        .unwrap();
    }
    assert_ne!(scenario.refs[0], original_focus.participant.parent);
    assert!(
        scenario.plan(true).is_err(),
        "an authenticated Some association cannot be replaced by a later same-native actor"
    );
    let mut substituted = *original_focus;
    substituted.participant.parent = scenario.refs[0].clone();
    assert!(substituted.is_valid());
    assert!(substituted.matches_activity_frame(&scenario.frame(true)));
    assert!(!substituted.matches_page(&scenario.page_source, &scenario.page, &scenario.page_ref));
}
