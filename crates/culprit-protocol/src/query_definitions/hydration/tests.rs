use super::*;

struct Empty;
#[async_trait::async_trait]
impl DefinitionLookup for Empty {
    async fn lookup(&self, versions: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>> {
        Ok(vec![None; versions.len()])
    }
}

fn key(kind: BodyKind, id: u32, bytes: u32) -> BodyVersion {
    BodyVersion {
        kind,
        native_id: id.to_string(),
        digest: culprit_model::plan::digest(&id.to_le_bytes()),
        identity: culprit_model::plan::digest(&id.to_be_bytes()),
        source_bytes: bytes,
    }
}

#[test]
fn priority_preserves_every_miss_and_groups_compatible_projections_before_other_queries() {
    let queue = HistoryDefinitions::new(Arc::new(Empty));
    for (id, kind, priority, size) in [
        (1, BodyKind::Query, false, 25),
        (2, BodyKind::Plan, true, 600),
        (3, BodyKind::Plan, false, 10),
        (4, BodyKind::Plan, true, 50),
        (5, BodyKind::Query, true, 100),
    ] {
        queue.defer(MissingBody { priority, version: key(kind, id, size) }).unwrap();
    }
    let missing = queue.take_missing().unwrap();
    assert_eq!(
        missing.iter().map(|miss| miss.version.native_id.as_str()).collect::<Vec<_>>(),
        ["5", "4", "2", "1", "3"]
    );
    assert!(queue.take_missing().unwrap().is_empty());
}

#[test]
fn a_missing_body_that_the_server_did_not_deliver_says_so() {
    let (slow, changed, new) = (key(BodyKind::Plan, 1, 100), key(BodyKind::Plan, 2, 100), key(BodyKind::Query, 3, 100));
    let reasons = [(slow.digest.clone(), PayloadUnavailable::NotInTime)].into();
    let queue = HistoryDefinitions::new(Arc::new(Empty)).explained_by(reasons);
    assert_eq!(queue.why_missing(&slow), PayloadUnavailable::NotInTime);
    let changed = BodyVersion { identity: slow.identity.clone(), ..changed };
    for version in [changed, new] {
        assert_eq!(queue.why_missing(&version), PayloadUnavailable::NotCollected);
    }
}

#[test]
fn work_never_mixes_kinds_or_exceeds_rows_or_bytes_even_if_every_body_grows_to_the_selected_limit() {
    let mut budget = CollectionBudget { page_rows: 2, page_bytes: 4096, ..CollectionBudget::default() };
    let mut keys = (1..=4).map(|id| key(BodyKind::Plan, id, 100)).collect::<Vec<_>>();
    assert_eq!(BodyRequest::batch_len(&keys, &budget), 2);
    budget.page_rows = 10;
    keys[3].kind = BodyKind::Query;
    assert_eq!(BodyRequest::batch_len(&keys, &budget), 3);
    keys[2].source_bytes = 1800;
    assert_eq!(BodyRequest::batch_len(&keys, &budget), 2);
    let heavy = (1..=5).map(|id| key(BodyKind::Plan, id, 2 * 1024 * 1024)).collect::<Vec<_>>();
    assert_eq!(BodyRequest::batch_len(&heavy, &CollectionBudget::upper_limits()), 1);
    let largest = key(BodyKind::Plan, 1, CollectionBudget::upper_limits().max_plan_bytes);
    assert_eq!(BodyRequest::batch_len(&[largest], &CollectionBudget::upper_limits()), 1);
}

#[test]
fn refresh_requires_the_original_queue_entry_and_the_same_identity_within_its_reservation() {
    let requested = key(BodyKind::Plan, 5, 800);
    let version = BodyVersion { digest: culprit_model::plan::digest(b"recompile"), ..requested.clone() };
    let mut result = BodyRead {
        requested: requested.clone(),
        observed: Some(ObservedBody {
            version: version.clone(),
            body: DefinitionBody::Plan(DefinitionPayload::from_redacted_text("<ShowPlanXML/>".into())),
        }),
    };
    assert!(result.matches(&requested));
    assert!(!result.matches(&version));
    for rejected in [
        BodyVersion { identity: culprit_model::plan::digest(b"different owner"), ..version.clone() },
        BodyVersion { kind: BodyKind::Query, ..version.clone() },
        BodyVersion { native_id: "8".into(), ..version.clone() },
        BodyVersion { source_bytes: 802, ..version.clone() },
    ] {
        result.observed.as_mut().unwrap().version = rejected;
        assert!(!result.matches(&requested));
    }
    let observed = result.observed.as_mut().unwrap();
    observed.version = requested.clone();
    observed.body = DefinitionBody::Plan(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
    assert!(!result.matches(&requested));
}

#[test]
fn one_admission_amortizes_owner_checks_but_keeps_large_bodies_isolated() {
    let mut budget = CollectionBudget::upper_limits();
    let mut plans = (1..=8).map(|id| key(BodyKind::Plan, id, 384 * 1024)).collect::<Vec<_>>();
    let count = BodyRequest::batch_len(&plans, &budget);
    assert_eq!(count, 6);
    assert_eq!(statement_groups(&plans[..count]).map(<[_]>::len).collect::<Vec<_>>(), [2, 2, 2]);
    budget.max_pages = 2;
    assert_eq!(BodyRequest::batch_len(&plans, &budget), 4);
    plans[2].source_bytes = 2 * 1024 * 1024;
    assert_eq!(BodyRequest::batch_len(&plans, &budget), 2);
    assert_eq!(BodyRequest::batch_len(&plans[2..], &budget), 1);
    budget.total_bytes = 512 * 1024;
    assert_eq!(BodyRequest::batch_len(&plans, &budget), 1);
    assert_eq!(BodyRequest::batch_len(&plans[2..], &budget), 0);
}
