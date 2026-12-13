use super::*;
use crate::{
    full_text_populations::{StatePermission, tests as fixtures},
    resources::test_support::{FakeRead, replace},
    value::Val,
};
const EXPECTED_SESSION_SETUP_QUERIES: u32 = 1;
#[tokio::test]
async fn native_platform_permission_policy_preserves_boxed_managed_instance_and_azure_authority() {
    for (edition, major, expected) in [
        (3, 15, StatePermission::ServerState),
        (3, 16, StatePermission::ServerPerformanceState),
        (8, 15, StatePermission::ServerState),
        (8, 16, StatePermission::ServerPerformanceState),
        (5, 12, StatePermission::AzureDatabase),
    ] {
        let platform = replace(
            &crate::instance::test_support::metadata(),
            &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))],
        );
        let frame = replace(
            &crate::activity::database_context::tests::row(edition),
            &[("major", Val::Int(i64::from(major))), ("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))],
        );
        let data = if edition == 5 {
            vec![Ok(vec![platform]), Ok(vec![frame])]
        } else {
            vec![Ok(vec![platform]), Ok(vec![crate::instance::test_support::epoch(100)]), Ok(vec![frame])]
        };
        let mut reader = FakeRead::new(data).with_generation(1);
        let context = Context::read(&mut reader, "original.invalid", 1433).await.unwrap();
        assert_eq!(require_owner(&context, &fixtures::selection()).unwrap(), expected, "edition{edition}/major{major}");
    }
}

#[test]
fn fresh_session_setup_is_reserved_inside_the_clamped_original_caller_query_cap() {
    let upper = CollectionBudget::upper_limits();
    assert_eq!(bounded_budget(&upper).max_queries, capture::MAX_READER_QUERIES + EXPECTED_SESSION_SETUP_QUERIES);
    assert_eq!(
        reader_budget(&upper).unwrap().max_queries + EXPECTED_SESSION_SETUP_QUERIES,
        capture::MAX_READER_QUERIES + EXPECTED_SESSION_SETUP_QUERIES
    );
    for total in [2, 6, 10, 11, 12] {
        let requested = CollectionBudget { max_queries: total, ..CollectionBudget::default() };
        assert_eq!(reader_budget(&requested).unwrap().max_queries + EXPECTED_SESSION_SETUP_QUERIES, total);
    }
    let only_setup = CollectionBudget { max_queries: EXPECTED_SESSION_SETUP_QUERIES, ..CollectionBudget::default() };
    assert_eq!(CollectionStop::from_error(&reader_budget(&only_setup).unwrap_err()), CollectionStop::QueryLimit);
}
