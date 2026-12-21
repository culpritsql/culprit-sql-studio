use super::SourceLabels;
use crate::{
    Observation, ObservationBody, RecordedSourceAcquisition, SnapshotDraft,
    redact::{redact_snapshot_in, stamp_snapshot_for_test},
};
use culprit_model::{
    CollectorNote, LocalizedText,
    coverage::{SourceOutcome, SourceState},
};
use culprit_model::{NativeIdentity, RedactionToken, SourceId, StampLookup};

const PRIVATE: &str = "private_provider_92a3";

fn snapshot() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap()
}

fn outcome(name: &str) -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse(name).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::raw(PRIVATE)),
    }
}

fn observation(name: &str) -> Observation {
    let source = RecordedSourceAcquisition::Unavailable { reason: culprit_model::message!("view.cleanup.invalid") };
    let mut observation = Observation::database(name, ObservationBody::SourceAcquisition(source))
        .with_coverage(outcome(name))
        .with_identity(NativeIdentity::new(PRIVATE).qualified(PRIVATE, PRIVATE));
    observation.key = PRIVATE.into();
    observation
}

fn shared(input: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    redact_snapshot_in(&crate::ResolvedSnapshot::resolve(input, &roster).unwrap()).unwrap()
}

#[test]
fn public_coverage_keeps_source_joins_states_and_only_the_authorized_table_suffix() {
    for keyed in [false, true] {
        let mut input = snapshot();
        let spoof = format!("redacted-{}", "f".repeat(64));
        let base = input.sources.len();
        let first = input.notes.len();
        input.sources.extend([outcome(PRIVATE), outcome(&spoof)]);
        input.notes.push(CollectorNote {
            collector: PRIVATE.into(),
            table: Some(format!("{PRIVATE}.private_db.public.orders")),
            message: LocalizedText::raw(PRIVATE),
        });
        input.notes.push(CollectorNote {
            collector: spoof.clone(),
            table: Some(format!("public.orders; select '{PRIVATE}'")),
            message: LocalizedText::raw(PRIVATE),
        });
        input.observations.push(observation(PRIVATE));
        if keyed {
            stamp_snapshot_for_test(&mut input);
        }
        let public = shared(&input);
        let wire = serde_json::to_string(&public).unwrap();
        assert!(!wire.contains(PRIVATE));
        assert!(!wire.contains("private_db"));
        assert!(!wire.contains(&spoof));
        assert_eq!(input.notes[first].collector, PRIVATE);
        let source = &public.sources[base];
        assert_eq!(source.state, SourceState::Partial);
        assert!(source.reason.is_some());
        assert_eq!(RedactionToken::parse(source.source.as_str()).is_ok(), keyed);
        assert_ne!(source.source, public.sources[base + 1].source);
        assert_eq!(source.source.as_str(), public.notes[first].collector);
        assert_eq!(public.notes[first].table.as_deref(), Some("….public.orders"));
        assert_eq!(public.sources[base + 1].source.as_str(), public.notes[first + 1].collector);
        assert!(public.notes[first + 1].table.is_none());
        let row = public.observations.iter().find(|row| row.source.as_str() == source.source.as_str()).unwrap();
        assert_eq!(row.coverage.as_ref(), Some(source));
        assert!(row.key.is_empty() && row.identity.is_none() && row.window.is_none());
        let again = shared(&public);
        assert_eq!(public.sources, again.sources);
        assert_eq!(serde_json::to_value(&public.notes).unwrap(), serde_json::to_value(&again.notes).unwrap());
        assert_eq!(public.observations, again.observations);
    }
}

#[test]
fn registered_sources_and_their_coverage_spellings_remain_readable() {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let lookup = StampLookup::unstamped();
    let mut labels = SourceLabels::for_test(&owner, &lookup);
    for id in crate::source_id::ALL {
        assert_eq!(labels.name(id), *id);
    }
    for id in [
        owner.as_str(),
        crate::observation::PROVIDER_ACQUISITION,
        crate::observation::SOURCE_ACQUISITION,
        culprit_postgres_knowledge::paged_capture::POSTGRES_CLEANUP_SOURCE,
        culprit_postgres_knowledge::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE,
        "Foreign Keys",
    ] {
        assert_eq!(labels.name(id), id);
    }
    let private = ["sensitive_name", "sensitive_name_2", "[source-name]#00000001"];
    let labels: std::collections::BTreeSet<_> = private.iter().map(|name| labels.name(name)).collect();
    assert_eq!(labels.len(), private.len());
}

#[test]
fn two_part_relation_owners_remove_the_database_from_a_collector_note() {
    let lookup = StampLookup::unstamped();
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let profile = owner.spec();
        let mut labels = SourceLabels::for_test(profile.id, &lookup);
        let mut note = CollectorNote {
            collector: culprit_model::coverage::sources::TABLES.into(),
            table: Some("commerce.orders".into()),
            message: LocalizedText::raw(PRIVATE),
        };
        labels.note(&mut note, profile.grammar());
        let expected =
            if profile.grammar().two_part_relation_leads_with_database { "….orders" } else { "commerce.orders" };
        assert_eq!(note.table.as_deref(), Some(expected), "{}", profile.id);
        assert_eq!(note.collector, culprit_model::coverage::sources::TABLES);
    }
}

#[test]
fn shared_envelopes_keep_valid_sample_coordinates_without_accepting_arbitrary_slot_metadata() {
    use culprit_model::catalog::IndexUsageScope;
    use culprit_model::resources::SequenceCapacity;
    let mut slot = observation(PRIVATE);
    slot.body = ObservationBody::IndexUsageScope(IndexUsageScope::AllReadMembers);
    let mut sample = observation(PRIVATE);
    sample.body = ObservationBody::Sequence(SequenceCapacity {
        name: "order_sequence".into(),
        table: Some("public.orders".into()),
        current: "23".into(),
        increment: "1".into(),
        minimum: "1".into(),
        maximum: "9223372036854775807".into(),
        cycles: false,
        allocated: false,
    });
    let mut invalid = sample.clone();
    invalid.identity = Some(NativeIdentity::new(""));
    assert!(!slot.is_valid_sample());
    assert!(!invalid.is_valid_sample());
    assert!(sample.is_valid_sample());
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let lookup = StampLookup::unstamped();
    let mut labels = SourceLabels::for_test(&owner, &lookup);
    for row in [&mut slot, &mut sample, &mut invalid] {
        labels.observation(row);
        assert!(!serde_json::to_string(row).unwrap().contains(PRIVATE));
    }
    assert!(slot.key.is_empty());
    assert!(!slot.is_valid_sample());
    assert!(sample.is_valid_sample());
    assert!(!invalid.is_valid_sample());
    assert_eq!(sample.source, invalid.source);
}

#[test]
fn public_native_gaps_replay_only_for_the_admitted_source_owner_and_argument_free_reason() {
    use culprit_model::i18n::{Message, MessageValue};
    let owner = culprit_portable_roster::engine_ids::MYSQL;
    let other = culprit_portable_roster::engine_ids::POSTGRES;
    let lookup = StampLookup::unstamped();
    let mut labels = SourceLabels::for_test(&owner, &lookup);
    let source = culprit_mysql_knowledge::jobs::SOURCE;
    let reason = culprit_model::message!("view.mysql_events.sharing_withheld");
    let mut read = outcome(source);
    read.state = SourceState::Unavailable;
    let mut forged = serde_json::to_value(LocalizedText::new(reason.clone())).unwrap();
    forged["text"] = PRIVATE.into();
    read.reason = Some(serde_json::from_value(forged).unwrap());
    labels.outcome(&mut read);
    assert_eq!(read.source, source);
    assert_eq!(read.reason_text(), Some(reason.render().as_str()));
    let mut replayed = read.clone();
    SourceLabels::for_test(&owner, &StampLookup::shared()).outcome(&mut replayed);
    assert_eq!(replayed, read);

    let omitted = culprit_model::message!("core.redact.collection_omitted");
    let mut foreign = read.clone();
    SourceLabels::for_test(&other, &lookup).outcome(&mut foreign);
    assert_eq!(foreign.reason_text(), Some(omitted.render().as_str()));
    let mut wrong_source = read.clone();
    wrong_source.source = culprit_model::SourceId::parse(culprit_model::coverage::sources::TABLES).unwrap();
    labels.outcome(&mut wrong_source);
    assert_eq!(wrong_source.reason_text(), Some(omitted.render().as_str()));

    let mut injected = reason;
    let Message::Catalog { arguments, .. } = &mut injected else { unreachable!() };
    arguments.insert("source".into(), MessageValue::Text(PRIVATE.into()));
    read.reason = Some(LocalizedText::new(injected));
    labels.outcome(&mut read);
    assert!(!serde_json::to_string(&read).unwrap().contains(PRIVATE));
    assert_eq!(read.reason_text(), Some(omitted.render().as_str()));
}

#[test]
fn retention_coverage_gap_wording_is_bound_to_the_postgresql_owner() {
    let source = culprit_postgres_knowledge::retention::RetentionCoverage::SOURCE;
    let reason = culprit_model::message!("view.cleanup.invalid");
    let omitted = culprit_model::message!("core.redact.collection_omitted");
    let lookup = StampLookup::unstamped();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let profile = owner.spec();
        let mut labels = SourceLabels::for_test(profile.id, &lookup);
        let mut read = outcome(source);
        read.reason = Some(LocalizedText::new(reason.clone()));
        let mut note = CollectorNote::recorded(source, reason.clone());
        labels.outcome(&mut read);
        labels.note(&mut note, profile.grammar());
        let expected = if owner.id() == culprit_portable_roster::engine_ids::POSTGRES { &reason } else { &omitted };
        assert_eq!(read.reason.as_ref().unwrap().source(), Some(expected), "{}", owner.id());
        assert_eq!(note.message.source(), Some(expected), "{}", owner.id());
        assert_eq!(read.source.as_str(), note.collector);
    }
}

#[test]
fn refused_reads_release_only_their_own_source_labels_for_every_builtin_owner() {
    let lookup = StampLookup::unstamped();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let mut labels = SourceLabels::for_test(owner.spec().id, &lookup);
        let mut reference = SourceLabels::for_test(owner.spec().id, &lookup);
        let first = reference.name("accepted-before");
        let next = reference.name("accepted-after");
        assert_ne!(first, next);
        labels
            .try_read(|labels| {
                assert_eq!(labels.name("accepted-before"), first);
                Ok(())
            })
            .unwrap();
        let refused = labels.try_read(|labels| {
            assert_eq!(labels.name("accepted-before"), first);
            assert_eq!(labels.name(PRIVATE), next);
            assert_ne!(labels.name("discarded"), next);
            Err::<(), _>(culprit_protocol::CollectionStop::InvalidPage.error())
        });
        assert!(refused.is_err());
        assert_eq!(labels.name("accepted-before"), first);
        assert_eq!(labels.name("accepted-after"), next);
        assert_ne!(labels.name(PRIVATE), next);
    }
}
