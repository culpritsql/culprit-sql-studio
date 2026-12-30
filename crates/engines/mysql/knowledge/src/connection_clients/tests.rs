use super::*;
use crate::reads::session::{Rec, Value};
use culprit_model::{
    CaptureIdentity, CaptureRevision, SourceFailure, derived_diagnosis::DerivedPartKind, redact::redact_message_values,
};
use culprit_protocol::{
    NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
    derived_diagnosis::responsibility::{NamedPart, PartEvidence},
};

const BEFORE: &str = "2026-12-30T14:00:00.500Z";
const AT: &str = "2026-12-30T14:05:00.000Z";
const TOO_SMALL_FOR_ALL: &str = "the limit is too small for all of them together";

pub(crate) fn reference(source: &str, set: &NativeCounterSet) -> DiagnosticEvidenceRef {
    reference_in("read", source, set)
}

/// The same row in the read with this name.
pub(crate) fn reference_in(read: &str, source: &str, set: &NativeCounterSet) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::OperationalSamples;
    let revision = CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() };
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(read, stream).unwrap(),
        capture: CaptureIdentity { observation_id: read.into(), revision: Some(revision) },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key: NativeRecordIdentity::Operational { source: source.into(), key: set.key().unwrap() },
        record_id: digest(set.identity.id.as_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

/// A client with this name and so many connections, on a server that allows 100.
pub(crate) fn client(name: &str, connections: u64, open: u64) -> Rec {
    Rec::from_values(vec![
        ("login", if name.is_empty() { Value::Null } else { "shop".into() }),
        ("application", if name.is_empty() { Value::Null } else { name.into() }),
        ("connections", connections.into()),
        ("busiest_host", "10.0.0.7".into()),
        ("of_busiest_host", connections.div_ceil(2).into()),
        ("names", "shown".into()),
        ("allowed", 100u64.into()),
        ("open_now", open.into()),
        ("most_open", 100u64.into()),
        ("most_open_at", "2026-12-30T14:03:00Z".into()),
    ])
}

fn seen(rows: &[Rec], coverage: Option<&StateSourceCoverage>) -> ConnectionClients {
    let mut clients = ClientRows::default();
    for row in rows {
        let set = counter_set(row).unwrap();
        clients.record(AT, &set, &reference(SOURCE, &set)).unwrap();
    }
    clients.finish(coverage)
}

/// The one that is named, and that no other is.
fn blamed(clients: &ConnectionClients) -> (DerivedPartKind, String) {
    use DerivedPartKind::{Application, Login, Setting};
    let all = [(Application, clients.application()), (Login, clients.login()), (Setting, clients.limit())];
    let mut named = all.into_iter().filter_map(|(kind, name)| {
        let is_listed = kind != Setting;
        let shown_by = if is_listed { PartEvidence::Listed } else { PartEvidence::EngineReported };
        let set = counter_set(&client("opening", 1, 1)).unwrap();
        let part = NamedPart { kind, shown_by, name: name? }.shown_in(reference("counter", &set)).unwrap();
        assert_eq!(part.evidence()[0].native_key.is_operational_from(SOURCE), is_listed, "the row that shows it");
        Some((kind, part.name().to_owned()))
    });
    let one = named.next().unwrap();
    assert_eq!(named.next(), None);
    one
}

/// The server says that it refused them because of this setting.
fn limit() -> (DerivedPartKind, String) {
    (DerivedPartKind::Setting, LIMIT.into())
}

/// What a person reads. A saved incident hides every text that doesn't say it is a name, so nothing may differ there.
pub(crate) fn said_and_saved(details: Vec<Message>) -> String {
    let said = Message::paragraph(details);
    let mut saved = said.clone();
    redact_message_values(&mut saved, &|_| "?".to_owned());
    assert_eq!(saved.render(), said.render());
    said.render()
}

fn said(clients: &ConnectionClients) -> String {
    said_and_saved(clients.details(BEFORE))
}

/// All others together had less than half, so nobody else can have had more. With exactly half, two can be alike.
#[test]
fn a_client_with_more_than_half_of_the_allowed_connections_is_responsible_and_one_with_half_is_not() {
    let clients = seen(&[client("nightly", 51, 97), client("web", 46, 97)], None);
    assert_eq!(blamed(&clients), (DerivedPartKind::Application, "nightly".into()));
    let text = said(&clients);
    assert!(text.contains("97 of the 100 allowed connections were in use"), "{text}");
    assert!(text.contains("nightly, with the login shop, had 51 of them, 26 from the host 10.0.0.7."), "{text}");
    assert!(text.contains("If Culprit was refused too, its logins are among them."), "{text}");

    let clients = seen(&[client("nightly", 50, 100), client("web", 50, 100)], None);
    assert_eq!(blamed(&clients), limit());
    assert_eq!(clients.limit(), Some(PartName::new(LIMIT).at("100")));
    assert!(said(&clients).contains(TOO_SMALL_FOR_ALL));
}

/// The refusals came before. Whoever has the most now can have been one of many, or have had all that were closed since.
#[test]
fn connections_that_are_closed_by_now_leave_open_who_had_the_most_until_too_few_are_missing() {
    let few = seen(&[client("web", 20, 30), client("nightly", 10, 30)], None);
    assert_eq!(blamed(&few), limit());
    assert!(said(&few).contains("nobody knows who had most of them when somebody was refused"), "{}", said(&few));
    // 30 are missing and the largest has 20, so it had at most 50 of 100.
    let rows = [("web", 20), ("nightly", 20), ("jobs", 20), ("mail", 10)].map(|(name, n)| client(name, n, 70));
    let spread = seen(&rows, None);
    assert!(blamed(&spread) == limit() && said(&spread).contains(TOO_SMALL_FOR_ALL), "{}", said(&spread));
    let rows = [("web", 21), ("nightly", 19), ("jobs", 19), ("mail", 11)].map(|(name, n)| client(name, n, 70));
    let unknown = seen(&rows, None);
    assert!(blamed(&unknown) == limit() && !said(&unknown).contains(TOO_SMALL_FOR_ALL), "{}", said(&unknown));
}

/// The list has the largest twenty. Whoever is missing has no more than the last of them.
#[test]
fn many_small_clients_are_an_even_spread_although_the_list_ends_before_the_last() {
    let rows = |listed: usize| (0..listed).map(|n| client(&format!("job-{n}"), 1, 98)).collect::<Vec<_>>();
    let is_spread = |listed| said(&seen(&rows(listed), None)).contains(TOO_SMALL_FOR_ALL);
    assert!(is_spread(MOST_CLIENTS));
    assert!(!is_spread(MOST_CLIENTS - 1), "79 connections belong to nobody in the list");
}

#[test]
fn the_most_at_one_time_is_told_only_if_it_was_between_the_two_reads() {
    let told = |at: Value| {
        let row = client("web", 60, 70).with_fields(&[("most_open_at", at)]);
        said(&seen(&[row], None)).contains("The most at one time were 100")
    };
    assert!(told("2026-12-30T14:03:00Z".into()));
    assert!(told("2026-12-30T14:00:00Z".into()), "the server cuts off the part of a second");
    assert!(!told("2026-12-30T13:59:59Z".into()));
    assert!(!told(Value::Null), "MariaDB doesn't say it before 11.0");
}

#[test]
fn a_server_without_the_names_of_applications_names_the_login_and_says_why() {
    for (names, why) in [("switched-off", "is off on this server"), ("not-allowed", "SELECT ON performance_schema.*")] {
        let row = client("web", 80, 90).with_fields(&[("application", Value::Null), ("names", names.into())]);
        let clients = seen(&[row], None);
        assert_eq!(blamed(&clients), (DerivedPartKind::Login, "shop".into()));
        let text = said(&clients);
        assert!(text.contains(why) && text.contains("The login shop had 80 of them"), "{text}");
    }
    let unfinished = seen(&[client("", 80, 90)], None);
    assert_eq!(blamed(&unfinished), limit(), "nobody knows whose they are");
    assert!(said(&unfinished).contains("80 of them hadn't finished their login"), "{}", said(&unfinished));
}

#[test]
fn a_missing_list_blames_no_client_and_names_the_right() {
    let refused = culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "SELECT command denied");
    let failure = SourceFailure::of(&refused, &["PROCESS"]);
    let coverage = StateSourceCoverage::unavailable(SOURCE.into(), failure, None);
    let clients = seen(&[], Some(&coverage));
    assert_eq!(blamed(&clients), limit());
    let text = said(&clients);
    assert!(text.contains("their list is missing") && text.contains("PROCESS"), "{text}");
}

#[test]
fn a_password_in_the_name_of_an_application_is_never_kept() {
    let row = client("job --password=hunter2", 80, 90);
    let set = counter_set(&row).unwrap();
    assert!(!format!("{set:?}").contains("hunter2"), "{set:?}");
}

#[test]
fn each_product_is_asked_by_its_own_clock_and_a_host_goes_without_its_port() {
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let [with, without] = [true, false].map(|instrumented| query(flavor, instrumented));
        assert!(with.contains("session_connect_attrs") && !with.contains("PROCESSLIST p"), "{with}");
        assert!(!without.contains("session_connect_attrs") && !without.contains(".threads"), "{without}");
        for sql in [with, without] {
            assert_eq!(
                sql.contains("CONVERT_TZ(MAX(s.most_at),'SYSTEM','+00:00')"),
                flavor == Flavor::Mariadb,
                "{sql}"
            );
            assert!(sql.ends_with(&format!("LIMIT {MOST_CLIENTS}")), "{sql}");
        }
    }
}
