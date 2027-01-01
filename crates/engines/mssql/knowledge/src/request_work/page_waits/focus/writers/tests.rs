//! A writer is only a candidate: its request, statement and plan have to match the receipts of the original wait.
use super::*;
use crate::request_work::original::redact_showplan_payload;
use crate::request_work::page_waits::writers::{
    MAX_PAGE_WAIT_WRITE_ACCESSES, MssqlPageWriteAccess, MssqlPageWritePlanProof, NativeWriterObservation,
    PageWaitWriterRequest, PageWriteOperation, PageWriterTargetState,
};
use crate::test_support::page_waits::{hide_object, shared_target, writer as fixture};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{ActivityWaitOwner, UnknownWaitOwner, activity::ACTIVITY_SESSIONS_SOURCE};

type PageWaitWriterObservation = NativeWriterObservation;

#[test]
fn a_writer_candidate_can_share_the_waiter_position_only_as_the_exact_original_request() {
    let (focus, _, _) = fixture();
    let waiter = focus.waiter.participant();
    let mut same_slot = focus.clone();
    same_slot.candidates[0].parent.row_ordinal = waiter.parent.row_ordinal;
    assert!(same_slot.candidates[0].parent.is_valid());
    assert!(!same_slot.is_valid());

    let mut same_record = focus.clone();
    same_record.candidates[0].parent.record_id = waiter.parent.record_id.clone();
    assert!(!same_record.is_valid());

    let mut selected = focus.clone();
    selected.candidates[0] = PageWaitWriterRequest {
        parent: waiter.parent.clone(),
        key: waiter.original.key.clone(),
        statement_identity: waiter.statement_identity.clone().unwrap(),
    };
    assert!(selected.is_valid());
    selected.candidates[0].statement_identity = NativeIdentity::new("other-statement");
    assert!(!selected.is_valid());
}

#[test]
fn a_writer_focus_cannot_reopen_an_unrelated_mapped_page_key() {
    let (mut focus, _, _) = fixture();
    let NativeRecordIdentity::Operational { key, .. } = &mut focus.page.native_key else { panic!() };
    *key = digest(b"another mapped page");
    assert!(focus.page.is_valid());
    assert!(!focus.is_valid());
    assert!(focus.key().is_err());
}

#[test]
fn the_writer_and_the_waiter_need_separate_originals_from_the_registered_page_source() {
    let (original, ..) = fixture();
    let mut reused = original.clone();
    reused.page.capture = reused.waiter.participant.parent.capture.clone();
    reused.page.batch_id = culprit_protocol::batch_id(&reused.page.capture.observation_id, reused.page.stream).unwrap();
    let mut foreign = original.clone();
    let NativeRecordIdentity::Operational { source, .. } = &mut foreign.page.native_key else { panic!() };
    *source = ACTIVITY_SESSIONS_SOURCE.into();
    let mut scope = original;
    scope.page.source_scope_id.clone_from(&scope.waiter.participant.parent.source_scope_id);
    for changed in [reused, scope, foreign] {
        assert!(changed.page.is_valid());
        assert!(!changed.is_valid());
        assert!(changed.key().is_err());
    }
}

#[test]
fn original_writer_coordinates_must_match_the_selected_wait_and_header() {
    let (original, _, row) = fixture();
    for native in ["5:1:43", "5:2:42", "6:1:42", "5:1:42 (unrecognized diagnostic text)"] {
        let mut focus = original.clone();
        let mut page = row.page.clone().unwrap();
        page.resource.native.id = native.into();
        page.request.wait.as_mut().unwrap().identified_resources = vec![page.resource.clone()];
        focus.waiter.resource = page.resource.clone();
        focus.waiter.participant.original = page.request.clone();
        focus.page.native_key =
            NativeRecordIdentity::Operational { source: page.source.clone(), key: page.key().unwrap() };
        assert!(focus.waiter.is_valid(), "the original request and selected wait agree");
        assert!(focus.address.matches_header(&focus.target.header));
        assert!(!focus.is_valid(), "{native}");
        assert!(focus.key().is_err(), "a contradictory focus cannot name a writer investigation");
    }
}

#[test]
fn selected_object_writers_keep_original_receipts_and_independent_unknown_latch_owner() {
    let (focus, context, row) = fixture();
    let roundtrip: PageWaitWriterObservation = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
    assert!(focus.accepts_observation(&context, &roundtrip));
    assert_ne!(row.candidates[0].request.as_ref().unwrap().key, row.page.as_ref().unwrap().request.key);
    assert!(matches!(
        row.page.as_ref().unwrap().request.wait.as_ref().unwrap().owners.as_slice(),
        [ActivityWaitOwner::Unknown { reason: UnknownWaitOwner::UntrackedLatch, .. }]
    ));
    assert_eq!(row.candidates[0].binding.as_ref().unwrap().accesses[0].operation, PageWriteOperation::Insert);
}

#[test]
fn writer_scope_request_and_native_binding_tampering_cannot_borrow_original_authority() {
    let (focus, context, row) = fixture();
    let bytes = serde_json::to_vec(&row).unwrap();
    let row: PageWaitWriterObservation = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&row).unwrap(), bytes);
    assert!(focus.accepts_observation(&context, &row));
    for field in ["member", "epoch", "role", "database"] {
        let mut changed = context.clone();
        match field {
            "member" => {
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition {
                    member.native.id = "other-member".into()
                }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition {
                    *epoch = Some("other-epoch".into())
                }
            }
            "role" => changed.database_writable = Some(false),
            _ => {
                changed.target =
                    culprit_model::identity::DatabaseIdentity::server(crate::ID, "other", "fixture.invalid", 1433, None)
                        .into()
            }
        }
        assert!(!focus.accepts_observation(&changed, &row), "{field}");
    }
    for field in ["generation", "statement", "parent", "native-plan", "node", "payload", "target", "wait-gone"] {
        let mut changed = row.clone();
        match field {
            "generation" => {
                changed.candidates[0].request.as_mut().unwrap().key.request.as_mut().unwrap().generation =
                    "reused".into()
            }
            "statement" => {
                changed.candidates[0].request.as_mut().unwrap().statement_identity.as_mut().unwrap().id =
                    "different-statement".into()
            }
            "parent" => changed.candidates[0].parent.record_id = digest(b"other-parent").into(),
            "native-plan" => {
                changed.candidates[0].binding.as_mut().unwrap().native_plan_sha256 = digest(b"other-native-plan").into()
            }
            "node" => changed.candidates[0].binding.as_mut().unwrap().accesses[0].node_id = 8,
            "payload" => changed.candidates[0].plan = redact_showplan_payload("<other/>"),
            "target" => changed
                .page
                .as_mut()
                .unwrap()
                .target
                .as_mut()
                .unwrap()
                .object
                .as_mut()
                .unwrap()
                .native
                .qualifiers
                .insert("modified_without_offset".into(), "2021-01-01T00:00:00.0000000".into())
                .map(|_| ())
                .unwrap_or(()),
            _ => changed.page.as_mut().unwrap().after_check.as_mut().unwrap().wait = PageWaitRelation::NoLongerObserved,
        }
        assert!(!focus.accepts_observation(&context, &changed), "{field}");
    }
}

#[test]
fn mutable_page_contents_are_not_incarnation_but_allocation_io_and_shared_scopes_are_refused() {
    let (focus, context, _) = fixture();
    let expected = focus.target.writer_target_key().unwrap();
    let mut target = *focus.target.clone();
    target.header.lsn = Some("00000002:00000030:0002".into());
    target.header.next_file_id = Some(1);
    target.header.next_page_id = Some(43);
    assert_eq!(target.writer_target_key().unwrap(), expected);
    for kind in [
        PageWaitTargetKind::Pfs,
        PageWaitTargetKind::Gam,
        PageWaitTargetKind::Sgam,
        PageWaitTargetKind::Iam,
        PageWaitTargetKind::Unclassified,
    ] {
        target.kind = kind;
        assert!(target.writer_target_key().is_err(), "{kind:?}");
    }
    let mut io = focus.clone();
    io.waiter.resource.kind = WaitResourceKind::PageIo;
    assert!(!io.is_valid());
    let mut shared = focus;
    let mut resource_context = context;
    if let SourcePartition::InstanceLocal { member: Some(member), .. } = &resource_context.partition {
        resource_context.target = CollectionTarget::Shared(member.clone());
    }
    shared.target.scope = PageTargetScope::SharedResource { context: Box::new(resource_context) };
    assert!(!shared.is_valid());
}

#[test]
fn unavailable_payload_and_changed_targets_withhold_writer_verdicts_without_inventing_absence() {
    let (focus, context, mut row) = fixture();
    row.candidates[0].plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert!(!focus.accepts_observation(&context, &row));
    row.candidates[0].binding = None;
    row.candidates[0].plan_identity = None;
    row.candidates[0].relation = PageWriterRelation::Unavailable;
    assert!(focus.accepts_observation(&context, &row));
    row.target_state = PageWriterTargetState::ChangedTarget;
    row.page = None;
    assert!(focus.accepts_observation(&context, &row));
    row.candidates[0].relation = PageWriterRelation::ReadOnlyPlan;
    assert!(!focus.accepts_observation(&context, &row), "missing payload is not a read-only plan");
}

fn with_target_state(mut row: PageWaitWriterObservation, state: PageWriterTargetState) -> PageWaitWriterObservation {
    row.target_state = state;
    if state != PageWriterTargetState::CurrentMapped {
        for candidate in &mut row.candidates {
            candidate.relation = PageWriterRelation::Unavailable;
            candidate.binding = None;
            candidate.plan_identity = None;
            candidate.plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable };
        }
    }
    row
}

#[test]
fn every_writer_target_state_checks_the_retained_requests_database_without_inventing_unknown_labels() {
    let (focus, context, original) = fixture();
    for state in [
        PageWriterTargetState::CurrentMapped,
        PageWriterTargetState::NoLongerObserved,
        PageWriterTargetState::ChangedTarget,
        PageWriterTargetState::Unavailable,
    ] {
        let mut row = with_target_state(original.clone(), state);
        assert!(focus.accepts_observation(&context, &row), "{state:?}");
        row.page.as_mut().unwrap().request.database = None;
        assert!(focus.accepts_observation(&context, &row), "missing labels remain unknown: {state:?}");
        row.page.as_mut().unwrap().request.database = Some("foreign-database".into());
        assert!(row.is_valid(), "the point is structurally valid: {state:?}");
        assert!(!focus.accepts_observation(&context, &row), "{state:?}");
    }
}

#[test]
fn no_writer_target_state_can_borrow_a_valid_shared_mapping() {
    let (focus, context, original) = fixture();
    for state in [
        PageWriterTargetState::CurrentMapped,
        PageWriterTargetState::NoLongerObserved,
        PageWriterTargetState::ChangedTarget,
        PageWriterTargetState::Unavailable,
    ] {
        let mut row = with_target_state(original.clone(), state);
        assert!(focus.accepts_observation(&context, &row), "{state:?}");
        let page = row.page.as_mut().unwrap();
        page.target =
            Some(Box::new(shared_target(page.target.as_ref().unwrap(), &page.observed_from, &page.observed_until)));
        assert!(page.is_valid(), "the shared page is independently valid: {state:?}");
        assert!(row.is_valid(), "raw native fields alone do not establish the database lookup scope: {state:?}");
        assert!(!focus.accepts_observation(&context, &row), "{state:?}");
    }
}

#[test]
fn proof_node_bound_and_exact_coverage_do_not_silently_drop_writers() {
    let (focus, context, row) = fixture();
    let accesses = (0..MAX_PAGE_WAIT_WRITE_ACCESSES as u32)
        .map(|node_id| MssqlPageWriteAccess { node_id, operation: PageWriteOperation::Update })
        .collect::<Vec<_>>();
    assert!(
        MssqlPageWritePlanProof::new(
            &focus.target,
            &row.candidates[0],
            digest(b"plan"),
            digest(b"statement"),
            accesses.clone()
        )
        .is_ok()
    );
    let mut overflow = accesses;
    overflow.push(MssqlPageWriteAccess {
        node_id: MAX_PAGE_WAIT_WRITE_ACCESSES as u32,
        operation: PageWriteOperation::Delete,
    });
    assert!(
        MssqlPageWritePlanProof::new(
            &focus.target,
            &row.candidates[0],
            digest(b"plan"),
            digest(b"statement"),
            overflow
        )
        .is_err()
    );
    let mut missing = row;
    missing.candidates.clear();
    assert!(!focus.accepts_observation(&context, &missing));
}

/// A login without VIEW DEFINITION reads the header too. Its numbers are enough to ask on, and enough to see a change.
#[test]
fn a_page_without_a_name_is_told_by_its_numbers() {
    let (mut focus, context, mut row) = fixture();
    let mut named = focus.target.clone();
    hide_object(&mut focus.target);
    named.header = focus.target.header.clone();
    hide_object(row.page.as_mut().unwrap().target.as_mut().unwrap());
    let candidate = &mut row.candidates[0];
    (candidate.relation, candidate.binding) = (PageWriterRelation::UnnamedTarget, None);
    row.focus_key = focus.key().unwrap();
    assert!(focus.is_valid() && focus.accepts_observation(&context, &row));

    let hidden = &focus.target;
    assert!(hidden.writer_target_key().is_err() && hidden.is_identified());
    assert_eq!(hidden.is_still(hidden), Some(true));
    let right_came_or_went = [hidden.is_still(&named), named.is_still(hidden)];
    assert_eq!(right_came_or_went, [Some(true); 2], "the numbers are the same, whoever sees the name");
    let changed = |change: fn(&mut MappedPageTarget)| {
        let mut later = *hidden.clone();
        change(&mut later);
        [later.is_still(hidden), later.is_still(&named)]
    };
    assert_eq!(changed(|page| page.header.object_id = Some("129".into())), [Some(false); 2]);
    assert_eq!(changed(|page| page.header.index_id = Some("2".into())), [Some(false); 2]);
    assert_eq!(changed(|page| page.header.partition_id = Some("129".into())), [Some(false); 2]);
    assert_eq!(changed(|page| page.header.allocation_unit_id = Some("129".into())), [Some(false); 2]);
    assert_eq!(changed(|page| page.header.lsn = Some("00000002:00000030:0002".into())), [Some(true); 2]);
    assert_eq!(changed(|page| page.header.partition_id = None), [None; 2], "a number is missing");
    assert_eq!(changed(|page| page.header.page_type = Some(11)), [None; 2], "it maps free space and is of no table");
    assert_eq!(changed(|page| page.object_lookup = None), [None; 2], "nobody said why it has no name");
}

/// Another database can have a page with the same numbers, and tempdb belongs to every request of the server.
#[test]
fn only_a_whole_page_of_the_requests_own_database_is_told_by_its_numbers() {
    let mut hidden = *fixture().0.target;
    hide_object(&mut hidden);
    assert!(hidden.is_identified());
    let shared = shared_target(&hidden, "2026-11-13T10:00:00Z", "2026-11-13T10:00:01Z");
    assert!(MappedPageIdentity::is_valid(&shared) && !shared.is_identified());
    assert_eq!([shared.is_still(&shared), shared.is_still(&hidden)], [None; 2]);
    let contradicts_its_header = MappedPageTarget { kind: PageWaitTargetKind::HeapData, ..hidden };
    assert!(!MappedPageIdentity::is_valid(&contradicts_its_header) && !contradicts_its_header.is_identified());
}

#[test]
fn unknown_index_names_and_contradictory_native_catalog_ids_cannot_authorize_writer_binding() {
    let (focus, _, _) = fixture();
    for field in ["name", "type", "index-id", "missing-index-id"] {
        let mut target = *focus.target.clone();
        let object = target.object.as_mut().unwrap();
        match field {
            "name" => object.index_name = None,
            "type" => {
                object.native.qualifiers.insert("index_type".into(), "0".into());
            }
            "index-id" => {
                object.native.qualifiers.insert("index_id".into(), "2".into());
            }
            _ => {
                object.native.qualifiers.remove("index_id");
            }
        }
        assert!(target.writer_target_key().is_err(), "{field}");
    }
    let mut heap = *focus.target;
    heap.kind = PageWaitTargetKind::HeapData;
    heap.header.page_type = Some(1);
    heap.header.index_id = Some("0".into());
    let object = heap.object.as_mut().unwrap();
    object.index_name = None;
    object.native.qualifiers.insert("index_type".into(), "0".into());
    object.native.qualifiers.insert("index_id".into(), "0".into());
    assert!(heap.writer_target_key().is_ok(), "an observed heap0 has no index name by native definition");
    heap.object.as_mut().unwrap().index_name = Some("unexpected-index".into());
    assert!(heap.writer_target_key().is_err());
}
