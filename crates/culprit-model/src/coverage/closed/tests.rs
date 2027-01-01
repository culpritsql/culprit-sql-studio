use super::*;
use crate::error::{DatabaseCode, DatabaseFailure, SourceRefusal};
use crate::error_detail::CollectionStop;
use crate::i18n::MessageValue;
use crate::{Capability, Coverage, Error, ErrorCode, ErrorDetail, Source, SourceState};

const NEW: &str = "Server 2";
const OLD: &str = "Server 1";
const STATE: &[DeclaredRight] =
    &[DeclaredRight::on_platforms("SEE STATE", &[NEW]), DeclaredRight::on_platforms("SEE ALL", &[OLD])];
const CATALOG: &[DeclaredRight] = &[DeclaredRight::everywhere("SEE CATALOG")];

const WAITS: Source = source("waits", STATE, &[Capability::WaitStats]);
const FILES: Source = source("files", STATE, &[]);
const TABLES: Source = source("tables", CATALOG, &[]);
const OPEN: Source = source("open", &[], &[]);

fn server() -> crate::ServerInfo {
    let server = serde_json::json!({
        "engine": "test", "product": "Test", "version": "1", "edition": null, "cloud": null, "platform": null,
        "database": "shop", "database_size_bytes": null, "started_at": null, "read_only_session": true,
        "capabilities": [], "missing": [],
    });
    serde_json::from_value(server).unwrap()
}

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
fn a_source_without_words_of_its_own_is_named_wherever_its_rows_are_missing() {
    const NAME: &str = "system.detached_parts";
    const BARE: Source = Source { reads: Source::BY_NAME, ..source(NAME, CATALOG, &[]) };
    assert_eq!(BARE.description(), "the rows of system.detached_parts");
    for language in crate::i18n::languages() {
        let others = (language.code != "en").then(|| BARE.description());
        crate::i18n::LanguageContext::new(&language.code).run(|| {
            assert_ne!(Some(BARE.description()), others, "{} has no such words", language.code);
            let mut coverage = Coverage::default();
            coverage.source_failed(&BARE, &refused());
            let closed = coverage.closed()[0].message().render();
            coverage.source_failed(&BARE, &Error::new(ErrorCode::Timeout, "too slow"));
            let reading = crate::message!("model.source.reading_failed", reads = BARE.reads_message(), error = "");
            let hidden = HiddenRows::NotKnown("SEE CATALOG").message(&BARE);
            for said in [closed, BARE.closed_message(&[]).render(), reading.render(), hidden.render()] {
                assert!(said.contains(&BARE.description()) && said.contains(NAME), "{}: {said}", language.code);
            }
        });
    }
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
    coverage.source_failed(
        &WAITS,
        &SourceRefusal::MissingRight { rights: vec!["SEE THIS".into()], every_read_asks: None }.into_error(),
    );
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

#[test]
fn an_empty_read_can_hide_rows_even_without_a_known_server_platform() {
    const NOTES: Source = source("notes", &[DeclaredRight::to_every_row("SEE NOTES")], &[]);
    let mut read = Coverage::default();
    read.completed(&NOTES, 0);
    read.completed(&TABLES, 0);
    let coverage = read.seen_with(|right| {
        assert_eq!(right, "SEE NOTES");
        Held::No
    });
    let outcomes = coverage.outcomes();
    let state = |source: &Source| outcomes.iter().find(|row| row.source.as_str() == source.name).unwrap().state;
    assert_eq!(state(&NOTES), SourceState::Partial);
    assert_eq!(state(&TABLES), SourceState::Empty);
    assert_eq!(coverage.closed()[0].right, named("SEE NOTES"));
}

#[test]
fn a_list_that_the_server_shortens_without_a_word_is_whole_only_if_the_login_sees_every_row() {
    const HIDING: &[DeclaredRight] = &[
        DeclaredRight::on_platforms("SEE NOTES + READ LISTS", &[NEW]).shows_every_row_with("SEE NOTES"),
        DeclaredRight::on_platforms("SEE ALL", &[OLD]),
    ];
    const NOTES: Source = source("notes", HIDING, &[Capability::TableStats]);
    let read = |rows: usize, platform| {
        let mut part = Coverage::default();
        part.read_rows(&NOTES, Ok(vec![(); rows]));
        part.completed(&FILES, 0);
        let mut whole = Coverage::default().on_platforms(platform);
        whole.merge(part.clone());
        whole.merge(part);
        whole
    };
    let state = |coverage: &Coverage, source: &Source| {
        coverage.outcomes().into_iter().find(|outcome| outcome.source.as_str() == source.name).unwrap().state
    };

    let asked = std::cell::RefCell::new(Vec::new());
    let whole = read(0, &[NEW]).seen_with(|right| {
        asked.borrow_mut().push(right);
        Held::Yes
    });
    assert_eq!(asked.into_inner(), ["SEE NOTES"], "one question for each source, about the part that hides rows");
    assert_eq!(state(&whole, &NOTES), SourceState::Empty);
    assert!(whole.closed().is_empty());

    for rows in [0, 2] {
        let short = read(rows, &[NEW]).seen_with(|_| Held::No);
        assert_eq!(state(&short, &NOTES), SourceState::Partial);
        assert_eq!(state(&short, &FILES), SourceState::Empty, "without this right the server refuses that one");
        assert_eq!(short.closed().iter().map(|one| one.right.clone()).collect::<Vec<_>>(), [named("SEE NOTES")]);
        assert_eq!(names(&short.closed()[0]), ["notes"]);

        let unknown = read(rows, &[NEW]).seen_with(|_| Held::NotKnown);
        assert_eq!(state(&unknown, &NOTES), SourceState::Partial);
        assert!(unknown.closed().is_empty(), "nobody knows that the login lacks it");
        assert_eq!(unknown.finish().2.len(), 1);

        let filtered = read(rows, &[NEW]).seen_with(|_| Held::Lacks("SEE PRIVATE NOTES"));
        assert_eq!(filtered.closed()[0].right, named("SEE PRIVATE NOTES"), "the login has the one that is declared");
    }
    assert_eq!(state(&read(0, &[OLD]).seen_with(|_| Held::No), &NOTES), SourceState::Empty);

    // An owner that asked nothing reports no whole list.
    let mut report = (server(), vec![], vec![], vec![]);
    read(0, &[NEW]).apply_to(&mut report.0, &mut report.1, &mut report.2, &mut report.3);
    assert_eq!(report.2.iter().find(|outcome| outcome.source.as_str() == "notes").unwrap().state, SourceState::Partial);
    assert_eq!((report.1.len(), report.3.len()), (1, 0));

    let slow = Error::new(ErrorCode::Timeout, "too slow");
    let mut half = read(1, &[NEW]);
    half.source_failed(&NOTES, &slow);
    let half = half.seen_with(|_| Held::No);
    assert_eq!(half.closed()[0].right, named("SEE NOTES"), "a faster server would still leave out rows");
    let said = half.outcomes().into_iter().find(|outcome| outcome.source.as_str() == "notes").unwrap();
    assert_eq!(said.state, SourceState::Partial);
    assert!(said.reason_text().unwrap().contains("too slow"), "{said:?}");

    let mut nothing = Coverage::default().on_platforms(&[NEW]);
    nothing.source_failed(&NOTES, &slow);
    let nothing = nothing.seen_with(|_| Held::No);
    assert_eq!(state(&nothing, &NOTES), SourceState::Unavailable);
    assert!(nothing.closed().is_empty(), "no row came, so none was left out");
}

/// A capture keeps one line for each source, so a list that can be short is said there and not in a note.
#[test]
fn the_line_of_one_source_says_too_that_its_list_can_be_short() {
    let line = |hidden| crate::StateSourceCoverage::collected("notes".into(), 2).without_hidden(hidden);
    let said = |line: &crate::StateSourceCoverage| {
        assert!(line.is_valid());
        (line.state, line.complete_scope, line.missing_right.clone())
    };
    assert_eq!(said(&line(None)), (SourceState::Collected, true, None));
    assert_eq!(line(None).missing_rows_message(), None);
    let lacks = line(Some(HiddenRows::Lacks("SEE NOTES")));
    assert_eq!(said(&lacks), (SourceState::Partial, false, Some(named("SEE NOTES"))));
    assert_eq!(lacks.records, 2, "what came stays");
    let not_known = line(Some(HiddenRows::NotKnown("SEE NOTES")));
    assert_eq!(said(&not_known), (SourceState::Partial, false, None));
    let words = message!(
        "model.source.rows_not_proven",
        right = MessageValue::name("SEE NOTES"),
        reads = Message::from("notes")
    );
    assert_eq!(not_known.missing_rows_message(), Some(Message::paragraph(vec![words])));
    let judged = crate::StateSourceCoverage { state: SourceState::Collected, complete_scope: true, ..not_known };
    assert!(!judged.is_valid(), "a list of which nobody knows whether it's whole can't be complete");

    let failure = SourceFailure::from(ErrorCode::Timeout);
    let slow = crate::StateSourceCoverage::unavailable("notes".into(), failure.clone(), None);
    let unread = slow.clone().without_hidden(Some(HiddenRows::Lacks("SEE NOTES")));
    assert_eq!(unread, slow, "nothing came at all, and that has its own reason");
    let half = crate::StateSourceCoverage::collected("notes".into(), 2).with_failure(Some(failure));
    let half = half.without_hidden(Some(HiddenRows::Lacks("SEE NOTES")));
    assert_eq!((half.error_code, half.missing_right), (Some(ErrorCode::Timeout), None));
}
