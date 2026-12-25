use super::fixture::{native_row, replies};
use super::*;
use crate::activity::reads::held::IdentityDetail;
use crate::activity::reads::held::memory::fixture::{context, reader_with_identity};
use crate::request_work::memory::GrantStatementRelationship;
use crate::row::{Val, replace};
use crate::sql_parameter::SqlParameter;
use culprit_model::Counter;
use culprit_protocol::activity::ActivityWaitClass;
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionBudget, SourceShutdown};

pub(crate) fn native_lookup() -> GrantLookup {
    let row = native_row();
    let authority = crate::activity::reads::held::database_context::fixture::test_azure_authority(&row).unwrap();
    let context = authority.capture_context().unwrap();
    let original = crate::activity::reads::held::rows::record(&row).unwrap().unwrap().facts;
    let target = context.database.clone().into();
    let partition = authority.source_partition().unwrap();
    let statement_identity = original.statement_identity.as_ref();
    GrantLookup {
        origin: RequestOrigin {
            target: &target,
            partition: &partition,
            database_writable: context.writable,
            observed_at: &context.at,
            actor: &original.key,
            statement_identity,
            code: None,
        }
        .into_owned(),
        epoch: context.epoch.unwrap(),
        execution: None,
    }
}

#[test]
fn only_the_native_execution_grant_wait_class_authorizes_the_memory_question() {
    for (name, expected) in [
        ("RESOURCE_SEMAPHORE", Some(ActivityWaitClass::ExecutionGrant)),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", Some(ActivityWaitClass::CompilationAdmission)),
        ("CMEMTHREAD", None),
        ("MEMORY_ALLOCATION_EXT", None),
        ("RESOURCE_SEMAPHORE_FUTURE", None),
    ] {
        let row = replace(&native_row(), &[("wait_type", Val::Text(name.into()))]);
        assert_eq!(
            crate::activity::reads::held::rows::record(&row).unwrap().unwrap().facts.wait.unwrap().class,
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_original_generation_and_statement_are_filtered_before_sql_enrichment_without_an_extra_read() {
    let lookup = native_lookup();
    let statement = || Val::Text("EF".repeat(64));
    let changes = [("sql_handle", statement()), ("grant_sql_handle", statement()), ("grant_session_id", Val::Int(43))];
    let other = replace(&replace(&native_row(), &changes), &[("session_id", Val::Int(43))]);
    let mut reader = reader_with_identity(replies(vec![native_row(), other], true), IdentityDetail::AzureDatabase);
    let (capture, participants) = reader.capture_grant_participants(&lookup).await.unwrap();
    assert_eq!(capture.observations.len(), 2);
    assert_eq!(capture.observations[0].requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    let GrantParticipants::Observed { subject, resource, peers } = participants else { panic!() };
    assert_eq!(subject, capture.observations[0].identity);
    assert_eq!(resource, capture.observations[0].resource);
    assert_eq!(peers, vec![capture.observations[1].identity.clone()]);
    assert!(!capture.observations[1].request.as_ref().unwrap().statement.is_available());
    assert_eq!(capture.observations[1].statement_relationship, GrantStatementRelationship::Unresolved);
    assert_eq!(reader.query_count(), 5);
    let [SqlParameter::Text(selectors), ..] = reader.session().calls[4].parameters.as_slice() else { panic!() };
    assert!(selectors.contains(&"AB".repeat(64)));
    assert!(!selectors.contains(&"EF".repeat(64)));
    assert!(reader.verify_memory_context(&capture.owner).await.unwrap().has_qualified_local_owner());
    assert_eq!(reader.query_count(), 6, "same query count as the original snapshot reader");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_recycled_request_changed_statement_or_unverified_handle_never_gets_replacement_sql() {
    for changes in [
        vec![("request_generation", Val::Text("2020-01-01T07:58:02".into()))],
        vec![("statement_start", Val::Int(2))],
        vec![("grant_sql_handle", Val::Null)],
    ] {
        let mut reader =
            reader_with_identity(replies(vec![replace(&native_row(), &changes)], false), IdentityDetail::AzureDatabase);
        let (capture, participants) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
        assert!(matches!(participants, GrantParticipants::Unverified));
        assert!(capture.observations.is_empty());
        assert_eq!(reader.query_count(), 4, "no SQL detail read for an unqualified replacement");
        reader.verify_memory_context(&capture.owner).await.unwrap();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_absent_grant_is_not_a_missing_request_or_permission_to_enrich_another_participant() {
    let other = replace(&native_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
    let mut reader = reader_with_identity(replies(vec![other], false), IdentityDetail::AzureDatabase);
    let (capture, participants) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
    assert!(matches!(participants, GrantParticipants::NotObserved));
    assert!(capture.observations.is_empty());
    assert_eq!(reader.query_count(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_native_owner_or_unknown_parent_role_stops_before_grant_columns_or_observations() {
    for unknown_role in [false, true] {
        let mut lookup = native_lookup();
        let scripted = if unknown_role {
            let origin = lookup.origin.as_origin();
            lookup.origin = RequestOrigin { database_writable: None, ..origin }.into_owned();
            vec![]
        } else {
            let observed = replace(
                &context(),
                &[("physical_incarnation", Val::Text("different-native-database-generation".into()))],
            );
            vec![Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]), Ok(vec![observed])]
        };
        let mut reader = reader_with_identity(scripted, IdentityDetail::AzureDatabase);
        let error = reader.capture_grant_participants(&lookup).await.err().unwrap();
        assert_eq!(
            CollectionStop::from_error(&error),
            if unknown_role { CollectionStop::SourceUnavailable } else { CollectionStop::SourceChanged }
        );
        assert_eq!(reader.query_count(), if unknown_role { 0 } else { 2 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn only_verified_same_resource_peers_survive_and_masked_resources_never_gain_a_roster() {
    for masked in [false, true] {
        let original = if masked { replace(&native_row(), &[("grant_pool_id", Val::Null)]) } else { native_row() };
        let peer = replace(&native_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
        let other_resource = replace(
            &peer,
            &[("session_id", Val::Int(44)), ("grant_session_id", Val::Int(44)), ("grant_semaphore_id", Val::Int(1))],
        );
        let changed = replace(
            &peer,
            &[("session_id", Val::Int(45)), ("grant_session_id", Val::Int(45)), ("grant_sql_handle", Val::Null)],
        );
        let foreign = replace(
            &peer,
            &[("session_id", Val::Int(46)), ("grant_session_id", Val::Int(46)), ("scope_basis", Val::Int(5))],
        );
        let mut reader = reader_with_identity(
            replies(vec![original, peer, other_resource, changed, foreign], true),
            IdentityDetail::AzureDatabase,
        );
        let (capture, participants) = reader.capture_grant_participants(&native_lookup()).await.unwrap();
        assert!(!capture.complete_scope, "unverified grants still count against population coverage");
        assert_eq!(capture.observations.len(), if masked { 1 } else { 2 });
        let GrantParticipants::Observed { resource, peers, .. } = participants else { panic!() };
        assert_eq!(peers.len(), usize::from(!masked));
        assert_eq!(resource.is_none(), masked);
        assert_eq!(reader.query_count(), 5, "peer metadata uses the existing native frame");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn one_row_cost_approval_cannot_read_or_publish_a_larger_native_set_by_filtering_it() {
    let peer = replace(&native_row(), &[("session_id", Val::Int(43)), ("grant_session_id", Val::Int(43))]);
    let io = crate::session::scripted::FakeRead::new(replies(vec![native_row(), peer], false));
    let options = crate::activity::reads::held::ReadOptions {
        budget: CollectionBudget { max_snapshot_rows: 1, ..Default::default() },
        identity: IdentityDetail::AzureDatabase,
    };
    let mut reader = crate::activity::reads::held::memory::fixture::reader_with_options(io, options);
    let error = reader.capture_grant_participants(&native_lookup()).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(reader.query_count(), 4, "the limit applies before selection and SQL enrichment");
    assert_eq!(reader.session().calls[3].limit, 2, "one native allowance plus its overflow sentinel");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
