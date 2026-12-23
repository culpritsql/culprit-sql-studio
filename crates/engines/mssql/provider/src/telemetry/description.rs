#[cfg(test)]
mod tests {
    use crate::{
        resources::test_support::FakeRead,
        value::{Rec, Val},
    };
    use culprit_model::ErrorCode;
    use culprit_mssql_knowledge::database_identity::profile::identity;
    use culprit_mssql_knowledge::query_store::reads::history::settings;
    use culprit_protocol::wait_semantics::WaitCaptureState;

    fn options(state: &str) -> Rec {
        crate::resources::test_support::replace(
            &culprit_mssql_knowledge::query_store::reads::history::fixture::options(5, true),
            &[("actual_state_desc", Val::Text(state.into()))],
        )
    }

    #[tokio::test]
    async fn native_capture_mode_is_qualified_independently_from_historical_readability() {
        for (state, capture) in [("READ_CAPTURE_SECONDARY", true), ("READ_WRITE", true), ("READ_ONLY", false)] {
            let mut reader = FakeRead::new(vec![Ok(vec![options(state)])]);
            let settings = settings(&mut reader).await.unwrap();
            assert_eq!(settings.actual_state, state);
            assert_eq!(settings.layout.mode.accepts_local_capture(), capture);
            assert_eq!(settings.wait_capture, WaitCaptureState::Enabled);
            assert_eq!(reader.calls.len(), 1);
        }
    }

    #[tokio::test]
    async fn unknown_native_mode_is_unavailable_without_followup_or_configuration_changes() {
        let mut reader = FakeRead::new(vec![Ok(vec![options("FUTURE_MODE")])]);
        let error = settings(&mut reader).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(reader.calls.len(), 1);
        assert!(!reader.calls[0].sql.contains("ALTER"));
    }

    #[tokio::test]
    async fn logical_history_on_a_readable_replica_does_not_authorize_local_primary_only_sources() {
        let row = Rec::of(&[
            ("database_name", Val::Text("fixture".into())),
            ("incarnation", Val::Text("logical".into())),
            ("physical_incarnation", Val::Text("physical".into())),
            ("updateability", Val::Text("READ_ONLY".into())),
        ]);
        let mut history = FakeRead::new(vec![Ok(vec![row.clone()])]);
        let (database, physical) = crate::database_identity::read_azure(&mut history)
            .await
            .unwrap()
            .history_identity("fixture.invalid", 1433)
            .unwrap();
        assert_eq!(database.incarnation.as_deref(), Some("logical"));
        assert_eq!(physical, "physical");
        assert_eq!(history.calls.len(), 1);

        let mut operational = FakeRead::new(vec![Ok(vec![row])]);
        let error = identity(&mut operational, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(operational.calls.len(), 1);
        assert_eq!(history.calls[0].sql, operational.calls[0].sql, "one native identity projection/decoder");
    }
}
