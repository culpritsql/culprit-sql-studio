use super::*;
use TelemetryStream::{QueryRuntime, QueryWaits};
use culprit_model::error::TimeLimit;

fn page(stream: TelemetryStream, page: u32) -> Asked {
    Asked::Page { stream, page }
}

fn at(place: &Place) -> Option<(Option<ReadStep>, Option<String>, Option<u32>)> {
    place.complete(None).map(|read| (read.step, read.stream, read.page))
}

fn begun() -> Place {
    let mut place = Place::default();
    place.begin();
    place
}

#[test]
fn a_read_that_never_began_has_no_place() {
    let read = Some(StoppedRead::at_limit(TimeLimit::Statement));
    assert_eq!(Place::default().complete(read.clone()), None);
    assert_eq!(begun().complete(read.clone()), read);
}

#[test]
fn the_first_page_that_its_source_didnt_answer_stays_the_place() {
    let mut place = begun();
    assert_eq!(at(&place), None, "while a source describes itself, only it knows more");
    for number in [1, 2] {
        place.ask(page(QueryRuntime, number));
        // A capture that runs out of time leaves the question open.
        assert_eq!(at(&place), Some((Some(ReadStep::Page), Some("query-runtime".into()), Some(number))));
        place.answered();
        assert_eq!(at(&place), None);
    }
    let first = Some((Some(ReadStep::Page), Some("query-waits".into()), Some(3)));
    place.ask(page(QueryWaits, 3));
    place.stopped();
    assert_eq!(at(&place), first);
    // The source refuses everything after that.
    place.ask(page(QueryRuntime, 1));
    assert_eq!(at(&place), first);
    place.stopped();
    assert_eq!(at(&place), first);
}

#[test]
fn a_source_keeps_its_own_part_and_gets_the_stream_and_its_page() {
    let own = StoppedRead { limit: Some(TimeLimit::Statement), page: Some(9), ..StoppedRead::ended() };
    let mut place = begun();
    assert_eq!(place.complete(Some(own.clone())), Some(own.clone()));
    place.ask(page(QueryWaits, 2));
    let in_stream = StoppedRead { stream: Some("query-waits".into()), page: Some(2), ..own.clone() };
    for (step, told) in [(None, ReadStep::Page), (Some(ReadStep::Connect), ReadStep::Connect)] {
        let read = place.complete(Some(StoppedRead { step, ..own.clone() }));
        assert_eq!(read, Some(StoppedRead { step: Some(told), ..in_stream.clone() }));
    }
    place.answered();
    place.ask(Asked::Recheck);
    assert_eq!(place.complete(Some(own.clone())), Some(StoppedRead { step: Some(ReadStep::Recheck), ..own.clone() }));
    let connecting = StoppedRead { step: Some(ReadStep::Connect), ..own };
    assert_eq!(place.complete(Some(connecting.clone())), Some(connecting));
}
