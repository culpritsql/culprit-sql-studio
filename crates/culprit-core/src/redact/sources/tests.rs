use super::SourceLabels;
use crate::{
    Observation, ObservationBody, RecordedSourceAcquisition, SnapshotDraft,
    redact::{redact_snapshot_in, stamp_snapshot_for_test},
};
use culprit_model::{
    CollectorNote, LocalizedText,
    coverage::{SourceOutcome, SourceState, StateSourceCoverage, UnreadCount},
};
use culprit_model::{NativeIdentity, SourceId, StampLookup};

const PRIVATE: &str = "private_provider_92a3";

fn snapshot() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap()
}

fn outcome(name: &str) -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse(name).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::engine(PRIVATE)),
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
fn shared_coverage_names_its_sources_and_hides_their_free_text() {
    let mut input = snapshot();
    let base = input.sources.len();
    let first = input.notes.len();
    input.sources.push(outcome("provider_92a3"));
    input.notes.push(CollectorNote {
        collector: "provider_92a3".into(),
        table: Some(format!("public.orders; select '{PRIVATE}'")),
        message: LocalizedText::engine(PRIVATE),
    });
    input.observations.push(observation("provider_92a3"));
    stamp_snapshot_for_test(&mut input);
    let public = shared(&input);
    assert!(!serde_json::to_string(&public).unwrap().contains(PRIVATE));
    let source = &public.sources[base];
    assert_eq!(source.state, SourceState::Partial);
    assert!(source.reason.is_some());
    assert_eq!(source.source, input.sources[base].source);
    assert_eq!(public.notes[first].collector, input.notes[first].collector);
    assert!(public.notes[first].table.is_none());
    let row = public.observations.iter().find(|row| row.source.as_str() == source.source.as_str()).unwrap();
    assert_eq!(row.coverage.as_ref(), Some(source));
    assert!(row.key.is_empty() && row.identity.is_none() && row.window.is_none());
    let again = shared(&public);
    assert_eq!(public.sources, again.sources);
    assert_eq!(serde_json::to_value(&public.notes).unwrap(), serde_json::to_value(&again.notes).unwrap());
    assert_eq!(public.observations, again.observations);
}

#[test]
fn every_source_keeps_its_name() {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let lookup = StampLookup::unstamped();
    let mut labels = SourceLabels::for_test(&owner, &lookup);
    for id in crate::source_id::ALL.iter() {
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
}

#[test]
fn a_collector_note_keeps_its_whole_table_name() {
    let lookup = StampLookup::unstamped();
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let profile = owner.spec();
        let mut labels = SourceLabels::for_test(profile.id, &lookup);
        let mut note = CollectorNote {
            collector: culprit_model::coverage::sources::TABLES.into(),
            table: Some("commerce.orders".into()),
            message: LocalizedText::engine(PRIVATE),
        };
        labels.note(&mut note);
        assert_eq!(note.table.as_deref(), Some("commerce.orders"), "{}", profile.id);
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
        assert!(row.identity.is_none());
    }
    assert!(slot.key.is_empty());
    assert!(!slot.is_valid_sample());
    assert!(sample.is_valid_sample());
    assert!(!invalid.is_valid_sample());
    assert_eq!(sample.source, invalid.source);
}

/// A shared reason is written again from its recipe, so the text saved next to it doesn't matter.
#[test]
fn a_shared_reason_is_our_sentence_or_says_that_it_was_left_out() {
    use culprit_model::i18n::{Message, MessageValue};
    let reason = culprit_model::message!("view.cleanup.invalid");
    let omitted = culprit_model::message!("core.redact.collection_omitted");
    let mut tampered = serde_json::to_value(LocalizedText::new(reason.clone())).unwrap();
    tampered["text"] = PRIVATE.into();
    let mut injected = reason.clone();
    let Message::Catalog { arguments, .. } = &mut injected else { unreachable!() };
    arguments.insert("source".into(), MessageValue::Text(PRIVATE.into()));
    let cases = [
        (serde_json::from_value(tampered).unwrap(), &reason),
        (LocalizedText::new(injected), &omitted),
        (LocalizedText::engine(PRIVATE), &omitted),
    ];
    let lookup = StampLookup::unstamped();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let mut labels = SourceLabels::for_test(&owner.id(), &lookup);
        for (text, expected) in &cases {
            let mut read = outcome(culprit_model::coverage::sources::TABLES);
            read.reason = Some(text.clone());
            let mut note = CollectorNote {
                collector: culprit_model::coverage::sources::TABLES.into(),
                table: None,
                message: text.clone(),
            };
            labels.outcome(&mut read);
            labels.note(&mut note);
            for shown in [read.reason.as_ref().unwrap(), &note.message] {
                assert_eq!(shown.text(), expected.render(), "{}", owner.id());
                assert_eq!(shown.source(), Some(*expected), "{}", owner.id());
            }
            let first = read.clone();
            labels.outcome(&mut read);
            assert_eq!(read, first, "sharing it again changes nothing");
        }
    }
}

/// The name of a column and a number of rows say nothing about a customer.
#[test]
fn a_shared_reason_names_the_column_whose_counts_could_not_be_read() {
    let unread = |column: &str, rows, rows_left_out| UnreadCount { column: column.into(), rows, rows_left_out };
    let read = StateSourceCoverage::collected(culprit_model::coverage::sources::TABLES.into(), 4)
        .with_unread_counts(vec![unread("user_seeks", 3, false), unread("row_count", 1, true)]);
    let reason = LocalizedText::new(read.unread_counts_message().unwrap());
    let lookup = StampLookup::unstamped();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let mut shared = outcome(culprit_model::coverage::sources::TABLES);
        shared.reason = Some(reason.clone());
        SourceLabels::for_test(&owner.id(), &lookup).outcome(&mut shared);
        assert_eq!(shared.reason.as_ref(), Some(&reason), "{}", owner.id());
        assert!(reason.text().contains("user_seeks") && reason.text().contains("row_count"), "{}", reason.text());
    }
}

#[test]
fn refused_reads_release_only_their_own_labels_for_every_builtin_owner() {
    use culprit_model::SensitiveKind::PartitionId;
    let lookup = StampLookup::unstamped();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let mut labels = SourceLabels::for_test(owner.spec().id, &lookup);
        let mut reference = SourceLabels::for_test(owner.spec().id, &lookup);
        let first = reference.inner.project(PartitionId, "accepted-before");
        let next = reference.inner.project(PartitionId, "accepted-after");
        assert_ne!(first, next);
        labels
            .try_read(|labels| {
                assert_eq!(labels.inner.project(PartitionId, "accepted-before"), first);
                Ok(())
            })
            .unwrap();
        let refused = labels.try_read(|labels| {
            assert_eq!(labels.inner.project(PartitionId, "accepted-before"), first);
            assert_eq!(labels.inner.project(PartitionId, PRIVATE), next);
            assert_ne!(labels.inner.project(PartitionId, "discarded"), next);
            Err::<(), _>(culprit_protocol::CollectionStop::InvalidPage.error())
        });
        assert!(refused.is_err());
        assert_eq!(labels.inner.project(PartitionId, "accepted-before"), first);
        assert_eq!(labels.inner.project(PartitionId, "accepted-after"), next);
        assert_ne!(labels.inner.project(PartitionId, PRIVATE), next);
    }
}
