#[cfg(test)]
mod tests {
    use super::super::invalid_source;
    use crate::telemetry::{CollectionRead, TelemetryCollection};
    use culprit_model::error::Result;
    use culprit_protocol::TelemetryStream;
    use culprit_read::PagedProgress;
    fn page(next: Option<&str>) -> Result<CollectionRead> {
        Ok(CollectionRead::Page { records: vec![], next_cursor: next.map(String::from) })
    }
    #[test]
    fn only_drained_streams_authorize_one_verification() {
        let mut progress = PagedProgress::new(TelemetryCollection::QueryHistory.source_streams());
        assert!(progress.verifying().is_err());
        progress.describing().unwrap();
        progress.described();
        for stream in TelemetryCollection::QueryHistory.source_streams() {
            assert!(progress.verifying().is_err());
            progress.reading(*stream, None).unwrap();
            progress.read(*stream, page(None)).unwrap();
        }
        progress.verifying().unwrap();
        progress.verified();
        assert!(progress.verifying().is_err());
        assert!(progress.reading(TelemetryStream::QueryRuntime, None).is_err());
    }
    #[test]
    fn retired_description_or_page_requires_close_and_cannot_reopen() {
        let mut description = PagedProgress::new(TelemetryCollection::ResourceHistory.source_streams());
        description.describing().unwrap();
        assert!(description.describing().is_err());
        description.close();
        assert!(description.describing().is_err());
        let mut progress = PagedProgress::new(TelemetryCollection::ResourceHistory.source_streams());
        progress.describing().unwrap();
        progress.described();
        progress.reading(TelemetryStream::ResourceSamples, None).unwrap();
        assert!(progress.reading(TelemetryStream::ResourceSamples, None).is_err());
        assert!(progress.verifying().is_err());
        progress.close();
        assert!(progress.reading(TelemetryStream::ResourceSamples, None).is_err());
    }
    #[test]
    fn cursor_replay_or_source_failure_retires_the_observation() {
        for fail_native in [false, true] {
            let mut progress = PagedProgress::new(TelemetryCollection::ResourceHistory.source_streams());
            progress.describing().unwrap();
            progress.described();
            progress.reading(TelemetryStream::ResourceSamples, None).unwrap();
            progress.read(TelemetryStream::ResourceSamples, page(Some("next"))).unwrap();
            if fail_native {
                progress.reading(TelemetryStream::ResourceSamples, Some("next")).unwrap();
                assert!(
                    progress
                        .read(TelemetryStream::ResourceSamples, Err::<CollectionRead, _>(invalid_source()))
                        .is_err()
                );
            } else {
                assert!(progress.reading(TelemetryStream::ResourceSamples, None).is_err());
            }
            assert!(progress.reading(TelemetryStream::ResourceSamples, Some("next")).is_err());
            assert!(progress.verifying().is_err());
        }
    }
}
