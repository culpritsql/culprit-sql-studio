use super::*;
use crate::capture::scripted::{NoReferences, STREAM, Samples, roster, sample, source};
use culprit_evidence::analytical::test_support::{FixtureRow, FixtureSource};
use culprit_model::{Engine, EngineId, error::StoppedRead, test_support::profile};
use culprit_protocol::CollectionBudget;

/// It answers every question for an engine with this one.
struct Always(Engine);
impl CaptureFileAdmission<FixtureSource, FixtureRow> for Always {
    fn require(&self, _: &EngineId) -> Result<Engine> {
        Ok(self.0)
    }
}

fn rule<T>(result: Result<T>) -> Option<String> {
    result.err()?.diagnostic()?.locator_in_test().map(str::to_owned)
}
fn files(directory: &Path, request: CollectionBudget) -> CaptureFiles<Samples, NoReferences> {
    let capture = culprit_admission::observation_identity().unwrap();
    let mut files =
        CaptureFiles::<Samples, NoReferences>::create_in(Arc::new(roster()), directory, request, capture, None, None)
            .unwrap();
    files.describe(source()).unwrap();
    files
}

/// Otherwise the rows of one engine would be read with the rules of another.
#[test]
fn a_capture_belongs_to_the_engine_that_its_source_names() {
    let (request, source) = (CollectionBudget::default(), source());
    let header = |admission: &Always, earlier| {
        rule(Takes::<Samples>::header(admission, &request, &source, earlier).map(|takes| takes.owner))
    };
    let (own, other) = (Always(profile::engine()), Always(profile::sharded_engine()));
    assert_eq!((header(&own, None), header(&own, Some(own.0))), (None, None));
    assert_eq!(header(&other, None).as_deref(), Some("capture.description.admission_matches_owner"));
    assert_eq!(header(&own, Some(other.0)).as_deref(), Some("capture.description.owner_matches_target"));
}

/// Whoever reads the file of a stream takes each of its rows for one of this stream.
#[test]
fn a_row_is_refused_in_the_file_of_another_stream() {
    let (request, source, roster) = (CollectionBudget::default(), source(), roster());
    let capture = culprit_admission::observation_identity().unwrap();
    let takes = Takes::<Samples>::header(&roster, &request, &source, None).unwrap();
    let row = |stream| rule(takes.row(&capture, stream, &sample(1)));
    assert_eq!(row(STREAM), None);
    assert_eq!(row(TelemetryStream::QueryRuntime).as_deref(), Some("capture.encode.record_in_stream"));
}

/// Without its line break, the next row would stand in the same line, and nobody could read either of them.
#[test]
fn a_row_whose_line_break_has_no_room_is_refused_as_a_whole() {
    let root = tempfile::tempdir().unwrap();
    let mut whole = files(&root.path().join("whole"), CollectionBudget::default());
    assert!(whole.write_page(0, &[sample(1)]).unwrap().is_none());
    let line = whole.manifest.files[0].bytes;
    for (page_bytes, refusal) in [(line, None), (line - 1, Some(CollectionStop::ByteLimit))] {
        let request = CollectionBudget { page_bytes, ..CollectionBudget::default() };
        let mut files = files(&root.path().join(page_bytes.to_string()), request);
        let refused = files.write_page(0, &[sample(1)]).unwrap();
        assert_eq!(refused.map(|stop| stop.reason), refusal, "{page_bytes} of {line} bytes");
        assert_eq!(files.manifest.files[0].bytes, if refusal.is_some() { 0 } else { line });
    }
}

#[test]
fn only_a_capture_that_lacks_something_says_where_its_read_stopped() {
    for is_whole in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut files = files(&root.path().join("capture"), CollectionBudget::default());
        files.write_stream(0, &[sample(1), sample(2)]).unwrap();
        files.confirm_source(()).unwrap();
        files.manifest.stopped_read = Some(StoppedRead::ended());
        if !is_whole {
            files.stop(0, CollectionStop::TimedOut, None);
        }
        let CaptureArtifact { manifest, diagnostic } = files.finish_diagnosed(1).unwrap();
        let left = (!is_whole).then(StoppedRead::ended);
        assert_eq!(manifest.status == CollectionStatus::Complete, is_whole);
        assert_eq!(
            (&manifest.stopped_read, diagnostic.and_then(|diagnostic| diagnostic.stopped_read)),
            (&left, left.clone())
        );
    }
}
