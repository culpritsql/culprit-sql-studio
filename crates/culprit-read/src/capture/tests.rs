use super::*;
use culprit_model::error_detail::CollectionStop;

type Read = CollectionReadFields<(), String>;
const SAMPLE: TelemetryStream = TelemetryStream::ResourceSamples;

fn page(next: Option<&str>) -> Result<Read> {
    Ok(Read::Page { records: vec![], next_cursor: next.map(String::from) })
}

fn reading() -> PagedProgress {
    let mut progress = PagedProgress::new(&[SAMPLE]);
    progress.describing().unwrap().accept();
    progress
}

#[test]
fn only_drained_streams_authorize_one_verification() {
    let streams = [TelemetryStream::QueryRuntime, TelemetryStream::QueryWaits];
    let mut progress = PagedProgress::new(&streams);
    assert!(progress.verifying().is_err());
    progress.describing().unwrap().accept();
    for stream in streams {
        assert!(progress.verifying().is_err());
        progress.reading(stream, None).unwrap().deliver(page(None)).unwrap();
    }
    progress.verifying().unwrap();
    assert!(progress.verifying().is_err());
    assert!(progress.reading(TelemetryStream::QueryRuntime, None).is_err());
}

#[test]
fn retired_description_or_page_requires_close_and_cannot_reopen() {
    let mut description = PagedProgress::new(&[SAMPLE]);
    let _ = description.describing().unwrap();
    assert!(description.describing().is_err());
    description.close();
    assert!(description.describing().is_err());
    let mut progress = reading();
    let _ = progress.reading(SAMPLE, None).unwrap();
    assert!(progress.reading(SAMPLE, None).is_err());
    assert!(progress.verifying().is_err());
    progress.close();
    assert!(progress.reading(SAMPLE, None).is_err());
}

#[test]
fn cursor_replay_or_source_failure_retires_the_observation() {
    for fail_native in [false, true] {
        let mut progress = reading();
        progress.reading(SAMPLE, None).unwrap().deliver(page(Some("next"))).unwrap();
        if fail_native {
            assert!(progress.reading(SAMPLE, Some("next")).unwrap().deliver(Err::<Read, _>(invalid_source())).is_err());
        } else {
            assert!(progress.reading(SAMPLE, None).is_err());
        }
        assert!(progress.reading(SAMPLE, Some("next")).is_err());
        assert!(progress.verifying().is_err());
    }
}

#[test]
fn a_repeated_native_cursor_or_stopped_page_cannot_be_retried_or_verified() {
    for stopped in [false, true] {
        let mut progress = reading();
        progress.reading(SAMPLE, None).unwrap().deliver(page(Some("a"))).unwrap();
        let pending = progress.reading(SAMPLE, Some("a")).unwrap();
        if stopped {
            assert!(matches!(pending.deliver(Ok(Read::Stopped(CollectionStop::ByteLimit))), Ok(Read::Stopped(_))));
        } else {
            assert!(pending.deliver(page(Some("a"))).is_err());
        }
        assert!(progress.reading(SAMPLE, Some("a")).is_err());
        assert!(progress.verifying().is_err());
    }
}

#[test]
fn frozen_cursors_release_only_their_own_records_and_require_empty_streams_to_drain() {
    let runtime = TelemetryStream::QueryRuntime;
    let waits = TelemetryStream::QueryWaits;
    let empty = TelemetryStream::QueryDefinitions;
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let mut progress = PagedProgress::frozen(&[runtime, waits, empty], RecordEnvelope::default());
    progress.describing().unwrap().freeze([(runtime, 1_u32), (waits, 2), (runtime, 3)]).unwrap();
    for (stream, cursor, expected, next) in [
        (runtime, None, vec![1], Some("1")),
        (waits, None, vec![2], None),
        (runtime, Some("1"), vec![3], None),
        (empty, None, vec![], None),
    ] {
        assert!(progress.verifying().is_err());
        let page = progress.reading(stream, cursor).unwrap().deliver_frozen(&budget).unwrap();
        let CollectionReadFields::Page { records, next_cursor } = page else { panic!("frozen stream stopped") };
        assert_eq!(records, expected);
        assert_eq!(next_cursor.as_deref(), next);
    }
    progress.verifying().unwrap();
    assert!(progress.verifying().is_err());
}

#[test]
fn a_foreign_frozen_record_retires_the_entire_frame_before_publication() {
    let mut progress = PagedProgress::frozen(&[SAMPLE], RecordEnvelope::default());
    let pending = progress.describing().unwrap();
    assert!(pending.freeze([(SAMPLE, 1_u32), (TelemetryStream::QueryWaits, 2)]).is_err());
    assert!(progress.reading(SAMPLE, None).is_err());
    assert!(progress.verifying().is_err());
    progress.close();
    assert!(progress.describing().is_err());
}
