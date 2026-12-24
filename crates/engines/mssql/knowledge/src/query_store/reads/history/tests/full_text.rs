//! Who may read full-text populations, and what the read may spend.
use crate::catalog::reads::full_text_populations::StatePermission;
use crate::catalog::reads::full_text_populations::capture::require_owner;
use crate::local_source::Context;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;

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
            &crate::instance::fixture::metadata(),
            &[("edition", Val::Int(edition)), ("major", Val::Text(major.to_string()))],
        );
        let frame = replace(
            &crate::activity::reads::held::database_context::fixture::row(edition),
            &[("major", Val::Int(i64::from(major))), ("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))],
        );
        let data = if edition == 5 {
            vec![Ok(vec![platform]), Ok(vec![frame])]
        } else {
            vec![Ok(vec![platform]), Ok(vec![crate::instance::fixture::epoch(100)]), Ok(vec![frame])]
        };
        let mut reader = FakeRead::new(data).with_generation(1);
        let context = Context::read(&mut reader, "original.invalid", 1433).await.unwrap();
        assert_eq!(
            require_owner(&context, &crate::catalog::reads::full_text_populations::fixture::selection()).unwrap(),
            expected,
            "edition{edition}/major{major}"
        );
    }
}
