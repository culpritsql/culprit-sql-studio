use super::whose_incidents;
use crate::{
    CollectionTarget, DiagnosticEvidenceRef,
    source_read::tests::episode::{database, evidence},
};
use culprit_model::{
    DatabaseIdentity, Digest, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    identity::ConfiguredConnectionIdentity,
};

fn server(name: &str) -> CollectionTarget {
    CollectionTarget::Shared(SharedResourceIdentity {
        engine: database().engine(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("machine"),
        native: NativeIdentity::new(name),
    })
}

#[test]
fn an_answer_changes_the_incidents_of_whoever_gave_it() {
    let (database, server) = (database(), server("sales"));
    let row = evidence("allowed");
    let no_row: Option<&DiagnosticEvidenceRef> = None;
    for own in [&database, &server] {
        assert_eq!(whose_incidents(own, None), Some(own), "nobody had to ask");
        assert_eq!(whose_incidents(own, Some((own, no_row))), Some(own), "it needs nobody else's leave");
        assert_eq!(whose_incidents(own, Some((own, Some(&row)))), Some(own));
    }
}

#[test]
fn only_a_server_answers_for_somebody_else_and_only_if_a_row_allowed_it() {
    let (database, other): (_, CollectionTarget) =
        (database(), DatabaseIdentity::server(database().engine(), "stock", "db.invalid", 1000, None).into());
    let (asked, idle) = (server("sales"), server("stock"));
    let row = evidence("allowed");
    assert_eq!(whose_incidents(&asked, Some((&database, Some(&row)))), Some(&database));
    for somebody_else in [&database, &idle] {
        assert_eq!(whose_incidents(&asked, Some((somebody_else, None))), None, "no row allowed it");
    }
    assert_eq!(whose_incidents(&other, Some((&database, Some(&row)))), None, "another database");
    assert_eq!(whose_incidents(&other, Some((&asked, Some(&row)))), None, "a database knows nothing about its server");
}

#[test]
fn a_connection_that_nobody_has_opened_has_no_incidents() {
    let unseen =
        ConfiguredConnectionIdentity::new("collector", Digest::sha256(b"route").as_str(), "sales", database().engine());
    let unseen = CollectionTarget::ConfiguredConnection(unseen.unwrap());
    assert_eq!(whose_incidents(&unseen, None), None);
    assert_eq!(whose_incidents(&unseen, Some((&unseen, None))), None);
}
