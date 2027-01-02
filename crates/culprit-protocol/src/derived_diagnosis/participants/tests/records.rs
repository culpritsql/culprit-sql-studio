//! What a saved case may say, one part after the other, and what is left of it without one of its reads.
use super::*;

fn identified(name: &str) -> DerivedWaitResource {
    let native = NativeIdentity::new(name);
    DerivedWaitResource::Identified { resource: ObservedWaitResource { native, ..page() } }
}

fn shared(row: &str) -> DerivedSharedWait {
    DerivedSharedWait {
        observed_at: FIRST.into(),
        waited_for: Contended::Resource(page()),
        object: Some("orders".into()),
        object_seen_at: Some(FIRST.into()),
        object_kind: None,
        being_changed: None,
        by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters: 11 }],
        longest_ms: None,
        evidence: vec![receipt(row)],
    }
}

/// Two sessions of which one waits for the other, and a crowd that waits for a page.
fn full() -> DerivedParticipants {
    let mut whole = case([head("61"), affected("75")]);
    whole.edges = vec![DerivedWaitEdge { resource: Some(identified("2:1:128")), ..edge("75", "61", 5) }];
    whole.shared_waits = vec![shared("75")];
    whole
}

/// The waits of a case refer to these. One ID for two sessions would blame the wrong one.
#[test]
fn a_saved_case_names_who_took_part_and_when() {
    let valid = |change: fn(&mut DerivedParticipants)| {
        let mut whole = full();
        change(&mut whole);
        whole.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|whole| whole.entries[1].id = whole.entries[0].id.clone()));
    assert!(!valid(|whole| whole.entries.push(DerivedParticipant { id: String::new(), ..head("62") })));
    let named = |member_kind, member_id: &str, session| {
        let actor = DerivedActor::Shared { member_id: member_id.into(), member_kind, key: key(session) };
        let mut one = DerivedParticipant { id: "62".into(), actor: Some(actor), ..head("62") };
        one.sightings[0].evidence = receipt("62");
        case([head("61")]).entries.into_iter().chain([one]).collect::<Vec<_>>()
    };
    let digest = digest(b"member");
    for (kind, member, session, right) in [
        (SharedResourceKind::Instance, digest.as_str(), "62", true),
        (SharedResourceKind::Node, digest.as_str(), "62", true),
        (SharedResourceKind::Pool, digest.as_str(), "62", false),
        (SharedResourceKind::Instance, "member", "62", false),
    ] {
        let entries = named(kind, member, session);
        assert_eq!(DerivedParticipants { entries, ..Default::default() }.is_valid(), right, "{kind:?} {member}");
    }
    let nameless = DerivedActor::Shared {
        member_id: digest,
        member_kind: SharedResourceKind::Instance,
        key: ActivityKey { request: None, ..key("") },
    };
    assert!(!nameless.is_valid());
    assert!(!valid(|whole| whole.entries[0].client_process_id = Some(String::new())));
    assert!(!valid(|whole| {
        let too_long = serde_json::json!("l".repeat(ClientName::MOST_BYTES + 1));
        whole.entries[0].client_library = Some(serde_json::from_value(too_long).unwrap());
    }));
    assert!(!valid(|whole| whole.entries[0].evidence = vec![receipt("61"), receipt("61")]), "one row twice");
    assert!(!valid(|whole| whole.entries[1].sightings[0].observed_at = "this morning".into()));
}

/// The case shows it on its time line.
#[test]
fn a_sighting_has_a_time_and_no_empty_words() {
    let valid = |change: fn(&mut DerivedSighting)| {
        let mut seen = affected("75").sightings.remove(0);
        seen.wait =
            Some(DerivedSightingWait { wait_type: Some("LOCK".into()), resources: vec![page()], elapsed_ms: None });
        change(&mut seen);
        seen.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|seen| seen.observed_at = "this morning".into()));
    assert!(!valid(|seen| seen.native_state = Some(String::new())));
    assert!(!valid(|seen| seen.command = Some(String::new())));
    assert!(!valid(|seen| seen.database = Some("d".repeat(MAX_TEXT_BYTES + 1))));
    assert!(!valid(|seen| seen.wait.as_mut().unwrap().wait_type = Some(String::new())));
    assert!(!valid(|seen| seen.wait.as_mut().unwrap().resources[0].native = NativeIdentity::new("")));
    assert!(!valid(|seen| seen.transaction.as_mut().unwrap().id = Some(String::new())));
    assert!(!valid(|seen| seen.evidence.source_scope_id.clear()));
    fn held(amount: u64, total: u64) -> Option<DerivedHolding> {
        let (amount, total) = (Counter::new(amount), Some(Counter::new(total)));
        Some(DerivedHolding::Measured(HeldAmount { amount, total, unit: HeldUnit::Bytes }))
    }
    assert!(valid(|seen| seen.held = held(5, 9)) && !valid(|seen| seen.held = held(9, 5)), "more than there is");
}

/// The chain shows each wait with its lock. An empty name would look like a lock that nobody has.
#[test]
fn a_wait_names_its_lock_and_its_object_or_leaves_them_out() {
    let valid = |change: fn(&mut DerivedWaitEdge)| {
        let mut whole = full();
        change(&mut whole.edges[0]);
        whole.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|edge| edge.observed_at.clear()));
    assert!(!valid(|edge| edge.mode = Some(String::new())));
    assert!(!valid(|edge| edge.index = Some(String::new())));
    assert!(!valid(|edge| edge.evidence = vec![receipt("75"), receipt("75")]));
    let of = |resource| DerivedWaitEdge { resource: Some(resource), ..edge("75", "61", 5) }.is_valid();
    let graph = |lock: &str, place| DerivedWaitResource::GraphLock { lock: lock.into(), place };
    assert!(of(graph("keylock", 1)) && of(DerivedWaitResource::Lock { lock: "KEY".into() }));
    assert!(!of(graph("keylock", 0)), "the first lock of a graph is number 1");
    assert!(!of(graph("", 1)));
    assert!(!of(identified("")));
}

/// The case counts a crowd instead of naming everybody in it. Its row is all that proves it.
#[test]
fn a_crowd_has_a_time_a_resource_and_a_row() {
    let valid = |change: fn(&mut DerivedSharedWait)| {
        let mut whole = full();
        change(&mut whole.shared_waits[0]);
        whole.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|wait| wait.observed_at.clear()));
    assert!(!valid(|wait| {
        let native = NativeIdentity::new("");
        wait.waited_for = Contended::Resource(ObservedWaitResource { native, ..page() });
    }));
    assert!(!valid(|wait| wait.object = Some(String::new())));
    assert!(!valid(|wait| wait.object_seen_at = Some("before".into())));
    assert!(!valid(|wait| wait.by_type[0].wait_type.clear()));
    assert!(!valid(|wait| wait.evidence.clear()));
}

/// The collector keeps an original only for a while. What rests on a lost one has nothing that shows it any more.
#[test]
fn whoever_rests_on_a_lost_read_goes_with_the_waits_and_the_parts_that_need_it() {
    let text_from = DerivedEarlierText { read_at: FIRST.into(), capture: receipt("text").capture_ref() };
    let DerivedParticipantStatement::Supported { statement, mut support } = supported("s") else { unreachable!() };
    support[0].relations[0].said_in = Some(receipt("locks").capture_ref());
    let statement = DerivedStatement { text_from: Some(text_from), ..statement };
    let mut whole = case([head("61"), affected("75"), head("62"), affected("76"), affected("77")]);
    whole.entries[4].statements = vec![DerivedParticipantStatement::Supported { statement, support }];
    whole.edges = vec![edge("75", "61", 5), edge("76", "62", 5)];
    whole.shared_waits = vec![shared("75"), shared("80")];
    let part = |proof, row| ResponsiblePart::new(DerivedPartKind::Setting, "limit", proof, vec![receipt(row)]).unwrap();
    let worked = DerivedPartProof::RanAsParticipant { participant: "61".into(), when: vec![DerivedWhen::look(FIRST)] };
    whole.parts = vec![part(DerivedPartProof::EngineReported, "81"), part(worked, "82")];
    (whole.omitted_entries, whole.omitted_edges, whole.omitted_shared_waits) = (1, 2, 3);
    let left = |lost: &str| {
        let left = whole.clone().without_capture(&receipt(lost).capture);
        assert_eq!((left.omitted_entries, left.omitted_edges, left.omitted_shared_waits), (0, 0, 0));
        let names = left.entries.iter().map(DerivedParticipant::id).collect::<Vec<_>>().join(" ");
        let waits = left.edges.iter().map(|edge| edge.waiter.as_str()).collect::<Vec<_>>().join(" ");
        (names, waits, left.shared_waits.len(), left.parts.len())
    };
    let is = |names: &str, waits: &str, shared, parts| (names.to_owned(), waits.to_owned(), shared, parts);
    assert_eq!(left("another"), is("61 75 62 76 77", "75 76", 2, 2));
    assert_eq!(left("61"), is("75 62 76 77", "76", 2, 1), "nobody is left for whom the other one waited");
    assert_eq!(left("75"), is("61 62 76 77", "76", 1, 2));
    assert_eq!(left("81"), is("61 75 62 76 77", "75 76", 2, 1));
    for read in ["text", "locks"] {
        assert_eq!(left(read), is("61 75 62 76", "75 76", 2, 2), "{read}");
    }
}

/// Session 61 at two looks, with one request and one transaction. Another one waits for it at the second look.
fn twice(resource: Option<DerivedWaitResource>, role: Role) -> DerivedParticipants {
    let mut both = case([seen("61", role, FIRST, Some(false)), affected("75")]);
    let blocker = &mut both.entries[0];
    blocker.roles.push(DerivedRolesAt { when: DerivedWhen::look(LATER), roles: [role].into() });
    blocker.sightings[0].transaction.as_mut().unwrap().id = Some("7".into());
    let later = DerivedSighting { observed_at: LATER.into(), ..blocker.sightings[0].clone() };
    blocker.sightings.push(later);
    let of_another = DerivedWaitEdge { resource: Some(identified("another")), ..edge("76", "62", 5) };
    both.edges = vec![DerivedWaitEdge { resource, ..edge("75", "61", 5) }, of_another];
    both.edges.iter_mut().for_each(|edge| edge.observed_at = LATER.into());
    both
}

/// Otherwise a session would be blamed for a lock that it took with another request.
#[test]
fn a_proof_counts_at_another_look_only_for_the_same_request_or_transaction() {
    let (first, later) = (DerivedWhen::look(FIRST), DerivedWhen::look(LATER));
    let lock = || Some(identified("2:1:128"));
    let shown = |held: Option<DerivedWaitResource>| DerivedRelation {
        request: key("61").request,
        transaction: Some("7".into()),
        held,
        ..DerivedRelation::at(DerivedWhen::look(FIRST))
    };
    let counts = |case: &DerivedParticipants, relation: &DerivedRelation, shown_for, when| {
        case.counts_at(&case.entries[0], relation, shown_for, when)
    };
    let blocked = twice(lock(), Role::HeadBlocker);
    for shown_for in [ShownFor::TheRequest, ShownFor::TheTransaction] {
        assert!(counts(&blocked, &shown(lock()), shown_for, &later));
        assert!(!counts(&blocked, &shown(Some(identified("another"))), shown_for, &later));
        assert!(!counts(&blocked, &shown(None), shown_for, &later), "nothing says what it had");
        let nobody_knows = DerivedRelation { request: None, transaction: None, ..shown(lock()) };
        assert!(!counts(&blocked, &nobody_knows, shown_for, &later));
    }
    assert!(!counts(&blocked, &shown(lock()), ShownFor::ThatTime, &later));
    // The next request of the same session has the same transaction, and the next transaction can be in the same request.
    let mut changed = blocked.clone();
    let NativeRecordIdentity::Activity(seen) = &mut changed.entries[0].sightings[1].evidence.native_key else {
        unreachable!()
    };
    seen.request.as_mut().unwrap().id = "1".into();
    assert!(!counts(&changed, &shown(lock()), ShownFor::TheRequest, &later));
    assert!(counts(&changed, &shown(lock()), ShownFor::TheTransaction, &later));
    // Two rows of one look that don't agree name none of the two.
    let again = DerivedSighting { observed_at: LATER.into(), ..blocked.entries[0].sightings[0].clone() };
    changed.entries[0].sightings.push(again.clone());
    assert!(!counts(&changed, &shown(lock()), ShownFor::TheRequest, &later));
    let mut changed = blocked.clone();
    changed.entries[0].sightings[1].transaction.as_mut().unwrap().id = Some("8".into());
    assert!(counts(&changed, &shown(lock()), ShownFor::TheRequest, &later));
    assert!(!counts(&changed, &shown(lock()), ShownFor::TheTransaction, &later));
    changed.entries[0].sightings.push(again);
    assert!(!counts(&changed, &shown(lock()), ShownFor::TheTransaction, &later));
    // Memory isn't waited for by name. It counts for the request as long as that one had a part of it.
    let holder = twice(None, Role::Contributor);
    assert!(counts(&holder, &shown(None), ShownFor::TheRequest, &later));
    assert!(!counts(&holder, &shown(lock()), ShownFor::TheRequest, &later));
    assert!(!counts(&holder, &shown(None), ShownFor::TheTransaction, &later));
    // At the look itself, only another lock speaks against it.
    let mut same = blocked;
    for (waited_for, right) in [(lock(), true), (None, true), (Some(identified("another")), false)] {
        same.edges[0] = DerivedWaitEdge { resource: waited_for, ..edge("75", "61", 5) };
        assert_eq!(counts(&same, &shown(lock()), ShownFor::ThatTime, &first), right);
        assert!(counts(&same, &shown(None), ShownFor::ThatTime, &first));
    }
}

/// Proofs about two locks would look like two reasons for one wait.
#[test]
fn two_relations_are_about_one_wait_if_no_lock_and_no_time_differs() {
    let at = |when: &str, held: Option<&str>| DerivedRelation {
        held: held.map(identified),
        ..DerivedRelation::at(DerivedWhen::look(when))
    };
    assert!(at(FIRST, Some("a")).is_of_the_wait_of(&at(FIRST, Some("a"))));
    assert!(at(FIRST, Some("a")).is_of_the_wait_of(&at(FIRST, None)));
    assert!(!at(FIRST, Some("a")).is_of_the_wait_of(&at(FIRST, Some("b"))));
    assert!(!at(FIRST, Some("a")).is_of_the_wait_of(&at(LATER, Some("a"))));
    let valid = |change: fn(&mut DerivedRelation)| {
        let mut relation = DerivedRelation {
            request: key("61").request,
            transaction: Some("7".into()),
            said_in: Some(receipt("locks").capture_ref()),
            ..at(FIRST, Some("a"))
        };
        change(&mut relation);
        relation.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|relation| relation.when = DerivedWhen::look("then")));
    assert!(!valid(|relation| relation.request.as_mut().unwrap().id.clear()));
    assert!(!valid(|relation| relation.transaction = Some(String::new())));
    assert!(!valid(|relation| relation.held = Some(identified(""))));
    assert!(!valid(|relation| relation.said_in.as_mut().unwrap().source_scope_id.clear()));
}

/// Waits that were read one by one can look like a ring that never was. Only the server's own report proves it.
#[test]
fn a_ring_is_the_servers_own_only_if_it_reported_each_of_its_waits() {
    let when = DerivedWhen::look(FIRST);
    let reported = |waits: &[(&str, &str)]| {
        let mut case = waits_for(ring(&["61", "62"]), waits);
        case.edges.iter_mut().for_each(|edge| edge.basis = DerivedWaitBasis::DeadlockReport);
        case
    };
    let says = |case: &DerivedParticipants| {
        let members: Vec<_> = case.entries.iter().filter(|entry| ["61", "62"].contains(&entry.id())).collect();
        case.server_reported(&members, &when)
    };
    let around = [("61", "62"), ("62", "61")];
    assert!(says(&reported(&around)));
    assert!(!says(&reported(&[])), "nobody reported a wait");
    let mut one_read = reported(&around);
    one_read.edges[1].basis = DerivedWaitBasis::EngineReported;
    assert!(!says(&one_read));
    // Somebody behind the ring, and a wait at another time, say nothing about it.
    let mut others = reported(&around);
    others.entries.extend(case([affected("75")]).entries);
    others.edges.push(edge("75", "61", 5));
    others.edges.push(DerivedWaitEdge { observed_at: LATER.into(), ..edge("61", "62", 5) });
    assert!(says(&others));
}
