use super::*;
use crate::error::{DatabaseCode, DatabaseFailure, SourceRefusal};
use crate::error_detail::CollectionStop;
use crate::{Capability, Coverage, Error, ErrorCode, ErrorDetail, Source, SourceState};

const NEW: &str = "Server 2";
const OLD: &str = "Server 1";
const STATE: &[DeclaredRight] =
    &[DeclaredRight { right: "SEE STATE", on: &[NEW] }, DeclaredRight { right: "SEE ALL", on: &[OLD] }];
const CATALOG: &[DeclaredRight] = &[DeclaredRight::everywhere("SEE CATALOG")];

const WAITS: Source = source("waits", STATE, &[Capability::WaitStats]);
const FILES: Source = source("files", STATE, &[]);
const TABLES: Source = source("tables", CATALOG, &[]);
const OPEN: Source = source("open", &[], &[]);

const fn source(name: &'static str, needs: &'static [DeclaredRight], delivers: &'static [Capability]) -> Source {
    // Any two texts do: a test compares the names.
    let reads = match name.len() {
        4 => catalog_key!("engine.query_log.source.reads"),
        _ => catalog_key!("provider.shared_resources.details"),
    };
    Source { name, reads, delivers, needs }
}

fn refused() -> Error {
    Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, DatabaseCode::sql_state("42501"))
}

fn coverage_of(source: &Source) -> Coverage {
    let mut coverage = Coverage::default().on_platforms(&[NEW]);
    coverage.source_failed(source, &refused());
    coverage
}

fn named(right: &str) -> MissingRight {
    MissingRight::Named { rights: vec![right.into()] }
}

fn names(closed: &ClosedSources) -> Vec<&str> {
    closed.sources.iter().map(|closed| closed.source.as_str()).collect()
}

#[test]
fn a_missing_right_is_said_once_with_everything_that_it_closes() {
    let mut coverage = Coverage::default();
    for source in [&WAITS, &TABLES, &FILES] {
        assert!(coverage.read::<()>(source, Err(refused())).is_none());
    }
    coverage.source_failed(&OPEN, &Error::new(ErrorCode::Timeout, "too slow"));
    let coverage = coverage.on_platforms(&[NEW]);

    let closed = coverage.closed();
    assert_eq!(
        closed.iter().map(|closed| closed.right.clone()).collect::<Vec<_>>(),
        [named("SEE STATE"), named("SEE CATALOG")]
    );
    assert_eq!(names(&closed[0]), ["waits", "files"]);
    assert_eq!(names(&closed[1]), ["tables"]);
    let words = closed[0].message().render();
    assert!(words.starts_with("This login lacks SEE STATE. Without it, these can't be read in full: "), "{words}");
    for source in [&WAITS, &FILES] {
        assert!(words.contains(&source.description()), "{words}");
    }

    let (_, missing, notes, outcomes) = coverage.into_parts();
    assert_eq!(
        notes.iter().map(|note| note.collector.as_str()).collect::<Vec<_>>(),
        ["open"],
        "no note for each refusal"
    );
    let reason = format!("Reading {} in full needs SEE STATE, which this login lacks.", WAITS.description());
    assert_eq!(outcomes[0].state, SourceState::Unavailable);
    assert_eq!(outcomes[0].reason_text(), Some(reason.as_str()));
    assert_eq!(missing[0].reason.text(), reason, "a locked check names the right as well");
}

#[test]
fn a_right_has_the_name_of_this_server() {
    let on = |platforms: &'static [&'static str], source: &Source| {
        let mut coverage = Coverage::default().on_platforms(platforms);
        coverage.source_failed(source, &refused());
        let [closed] = &coverage.closed()[..] else { panic!("{:?}", coverage.closed()) };
        closed.right.clone()
    };
    let all = MissingRight::Named { rights: vec!["SEE STATE (Server 2)".into(), "SEE ALL (Server 1)".into()] };
    assert_eq!(on(&[NEW], &WAITS), named("SEE STATE"));
    assert_eq!(on(&[OLD], &WAITS), named("SEE ALL"));
    assert_eq!(on(&[], &WAITS), all, "nobody said which server it is");
    assert_eq!(on(&["Server 3"], &WAITS), all, "the declaration has no name for this one");
    assert_eq!(on(&["Server 3", OLD, NEW], &WAITS), named("SEE ALL"), "the first of its names that has a right");
    assert_eq!(on(&[NEW], &TABLES), named("SEE CATALOG"));
}

#[test]
fn a_refusal_knows_its_right_better_than_the_declaration() {
    let mut coverage = Coverage::default().on_platforms(&[NEW]);
    coverage.source_failed(&WAITS, &SourceRefusal::MissingRight { rights: vec!["SEE THIS".into()] }.into_error());
    coverage.source_failed(&OPEN, &refused());
    let closed = coverage.closed();
    assert_eq!(closed[0].right, named("SEE THIS"));
    assert_eq!(closed[1].right, MissingRight::NotKnown, "nobody declared one for it");
    let words = closed[1].message().render();
    assert!(words.starts_with("The server refused this login a part of the scan."), "{words}");
    let reason = format!("This login lacks the permission to read {}.", OPEN.description());
    assert_eq!(coverage.outcomes()[1].reason_text(), Some(reason.as_str()));
}

#[test]
fn a_part_of_a_source_can_be_closed_too() {
    let mut coverage = Coverage::default().on_platforms(&[NEW]);
    coverage.completed(&TABLES, 3);
    coverage.partly_failed(&TABLES, &refused(), WAITS.needs);
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    let closed = coverage.closed();
    assert_eq!((&closed[0].right, names(&closed[0])), (&named("SEE STATE"), vec!["tables"]), "the part's own right");

    // The part can also have words of its own, and then the source stays as it was read.
    let mut usage = Coverage::default().on_platforms(&[NEW]);
    usage.completed(&TABLES, 3);
    usage.part_closed(&Source { name: TABLES.name, ..WAITS }, None);
    assert_eq!(usage.outcomes()[0].state, SourceState::Collected);
    assert_eq!(usage.closed()[0].message(), coverage_of(&WAITS).closed()[0].message());
    assert_eq!(usage.into_parts().1[0].capability, Capability::WaitStats);

    // Without a right to name, the error itself says more. So it does if the server stopped for another reason.
    let mut stopped = Coverage::default();
    let error = refused().with_detail(ErrorDetail::CollectionStopped(CollectionStop::Cancelled));
    stopped.source_failed(&WAITS, &error);
    assert!(stopped.closed().is_empty());
    assert_eq!(stopped.outcomes()[0].reason_text(), Some(error.message_source().render().as_str()));

    for error in [refused(), Error::new(ErrorCode::Timeout, "too slow")] {
        let mut coverage = Coverage::default();
        coverage.partly_failed(&OPEN, &error, OPEN.needs);
        assert!(coverage.closed().is_empty());
        assert_eq!(coverage.outcomes()[0].reason_text(), Some(error.message_source().render().as_str()));
        assert_eq!(coverage.finish().2.len(), 1);
    }
}

#[test]
fn parts_of_a_scan_that_miss_the_same_right_say_it_together() {
    let part = |sources: &[&Source]| {
        let mut part = Coverage::default();
        sources.iter().for_each(|source| part.source_failed(source, &refused()));
        part
    };
    let mut whole = part(&[&WAITS]).on_platforms(&[NEW]);
    whole.merge(part(&[&FILES, &TABLES]));
    assert_eq!(whole.closed().iter().map(names).collect::<Vec<_>>(), [vec!["waits", "files"], vec!["tables"]]);

    let mut closed = whole.closed();
    merge(&mut closed, part(&[&TABLES, &WAITS]).on_platforms(&[NEW]).closed());
    assert_eq!(closed.iter().map(names).collect::<Vec<_>>(), [vec!["waits", "files"], vec!["tables"]], "each once");

    // The login gets its right while the scan runs, and a source is read again.
    forget(&mut closed, WAITS.name);
    assert_eq!(closed.iter().map(names).collect::<Vec<_>>(), [vec!["files"], vec!["tables"]]);
    forget(&mut closed, FILES.name);
    assert_eq!(closed.iter().map(names).collect::<Vec<_>>(), [vec!["tables"]], "a right that closes nothing is no gap");
}

#[test]
fn a_view_of_one_moment_says_of_each_source_why_it_is_missing_and_nothing_twice() {
    let mut coverage = Coverage::default();
    let slow = Error::new(ErrorCode::Timeout, "too slow");
    // Two reads of one source can meet the same refusal, or stop for two reasons.
    for (source, error) in [(&WAITS, refused()), (&WAITS, refused()), (&TABLES, refused()), (&TABLES, slow.clone())] {
        coverage.source_failed(source, &error);
    }
    coverage.source_failed(&OPEN, &slow);
    coverage.completed(&FILES, 3);
    coverage.note(FILES.name, slow.message_source());
    coverage.note(OPEN.name, OPEN.reads_message());
    let problems = coverage.on_platforms(&[NEW]).problems();
    let said: Vec<_> = problems.iter().map(|one| (one.collector.as_str(), one.message.text().to_owned())).collect();
    let reason = |source: &Source| source.closed_message(&[NEW]).render();
    let slow = slow.message_source().render();
    assert_eq!(
        said,
        [
            ("waits", reason(&WAITS)),
            ("tables", format!("{} {slow}", reason(&TABLES))),
            ("open", slow.clone()),
            ("files", slow),
            ("open", OPEN.description()),
        ]
    );
}
