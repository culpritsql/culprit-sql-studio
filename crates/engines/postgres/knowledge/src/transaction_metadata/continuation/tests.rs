use super::*;
use crate::{
    fixtures::{
        blocking_rows::Reader,
        cache_rows::cache_row,
        scripted::{self, AT},
    },
    reads::native::{metadata, transaction_metadata::observe_point},
    retention::RetentionCoverage,
    transaction_metadata::{
        invalid,
        test_support::{context, observed_answer, request::continuation},
    },
};
use culprit_model::{ActivityKey, DatabaseIdentity, NativeIdentity, plan::digest};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{CollectionBudget, SourcePartition};

#[tokio::test]
async fn a_nomination_needs_both_the_selected_transaction_point_and_its_canonical_record() {
    let mut next = continuation(digest(b"pending point"));
    let coverage = serde_json::to_string(&crate::retention::read::coverage(false)).unwrap();
    let mut reader = Reader::new(vec![
        Ok(vec![scripted::metadata_on_version(180_000, "f", "2026-11-14T00:00:00Z")]),
        Ok(vec![cache_row(Some("3"), Some("true"))]),
        Ok(vec![scripted::row(&[
            ("native_source", Some(RetentionCoverage::SOURCE)),
            ("native_values", Some(&coverage)),
        ])]),
        Ok(vec![scripted::statement_of("42", "SELECT * FROM orders", false)]),
        Ok(vec![cache_row(Some("0"), Some("false"))]),
    ]);
    let meta = metadata::activity(&mut reader, "fixture.invalid", 5432).await.unwrap();
    let request = &next.request;
    let point = observe_point(
        &mut reader,
        &meta,
        &CollectionBudget::default(),
        &request.original.key,
        request.statement_identity.as_ref().unwrap(),
        42,
        PROFILE.grammar(),
    )
    .await
    .unwrap()
    .unwrap();
    next.previous.native_key = culprit_protocol::NativeRecordIdentity::Operational {
        source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
        key: point.key().unwrap(),
    };
    let read = context(AT);
    assert!(next.nominated_by(&next.previous, &read, &point, |_| Ok(())));
    assert!(!next.nominated_by(&next.previous, &read, &point, |_| Err(invalid())));
    let mut foreign = next.previous.clone();
    foreign.payload_sha256 = digest(b"unrelated record").into();
    assert!(!next.nominated_by(&foreign, &read, &point, |_| Ok(())));

    let mut other_role = read.clone();
    other_role.database_writable = Some(false);
    let mut other_run = read.clone();
    if let SourcePartition::InstanceLocal { epoch, .. } = &mut other_run.partition {
        *epoch = Some("after a restart".into());
    }
    let mut other_server = read;
    other_server.target = DatabaseIdentity::server(crate::ID, "shop", "other.invalid", 5432, None).into();
    for elsewhere in [other_role, other_run, other_server] {
        assert!(!next.nominated_by(&next.previous, &elsewhere, &point, |_| Ok(())), "{elsewhere:?}");
    }
}

/// Otherwise an incident says how the wait of one request went on, and shows the caches of another one.
#[test]
fn a_second_look_follows_only_the_answer_about_the_same_request_and_statement() {
    let next = continuation(digest(b"row"));
    let request = &next.request.original;
    let mut first = observed_answer();
    first.basis.native_key = culprit_protocol::NativeRecordIdentity::Activity(request.key.clone());
    let about = |key: &ActivityKey, statement: &NativeIdentity| PostgresPrerequisite::ObservedTransactionMetadataWait {
        key: key.clone(),
        statement_identity: statement.clone(),
        mechanism: next.mechanism,
    };
    let statement = request.statement_identity.as_ref().unwrap();
    assert!(next.follows(&about(&request.key, statement), &first));
    assert!(!next.follows(&about(&request.key, &NativeIdentity::new("invoices")), &first));
    let another = crate::transaction_metadata::test_support::waiting_key();
    assert!(!next.follows(&about(&another, statement), &first));
}
