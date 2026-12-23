#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::tuning::*;

#[cfg(test)]
pub(crate) mod native;
#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::CollectionStop;
    use native::{forced_plans_sql, recommendations_sql};
    #[tokio::test]
    async fn terminal_tuning_failures_stop_siblings_without_retry_or_claiming_feature_absence() {
        use crate::resources::test_support::FakeRead;
        use culprit_model::{Error, ErrorCode};
        let failures = [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::Pressure]
            .into_iter()
            .map(CollectionStop::error)
            .chain(
                [ErrorCode::AuthFailed, ErrorCode::ConnectionFailed]
                    .into_iter()
                    .map(|code| Error::new(code, "fixture native failure")),
            );
        for failure in failures {
            let mut reader = FakeRead::new(vec![
                Ok(vec![culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::layout_row()]),
                Err(failure.clone().into()),
            ]);
            let report = read(&mut reader).await;
            assert_eq!(report.parts.len(), Kind::ALL.len());
            for (_, result) in report.parts {
                let error = result.unwrap_err();
                assert_eq!(error.code, failure.code);
                assert_eq!(error.detail, failure.detail);
            }
            assert_eq!(reader.calls.len(), 2);
        }
    }

    #[tokio::test]
    async fn a_completed_tuning_permission_error_keeps_independent_native_sources_available() {
        use crate::resources::test_support::FakeRead;
        use culprit_model::{Error, ErrorCode};
        let mut reader = FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::layout_row()]),
            Err(Error::new(ErrorCode::PermissionDenied, "fixture denied").into()),
            Ok(vec![]),
            Ok(vec![culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::forced_row()]),
            Ok(vec![]),
        ]);
        let report = read(&mut reader).await;
        assert_eq!(report.parts[0].1.as_ref().unwrap_err().code, ErrorCode::PermissionDenied);
        assert!(matches!(&report.parts[1].1, Ok(Some(values)) if values.rows.is_empty()));
        assert!(matches!(&report.parts[2].1, Ok(Some(values)) if values.rows.len() == 1));
        assert!(matches!(&report.parts[3].1, Ok(Some(values)) if values.rows.is_empty()));
        assert_eq!(reader.calls.len(), 5);
    }
    #[test]
    fn query_store_times_are_switched_to_utc_not_shifted_again() {
        // Query Store keeps datetimeoffset values: shifting them by the server's offset counted it twice.
        let forced = forced_plans_sql(true);
        assert!(forced.contains("SWITCHOFFSET(last_execution_time, '+00:00')"), "{forced}");
        assert!(!forced.contains("GETUTCDATE"));
        let recommendations = recommendations_sql();
        assert!(recommendations.contains("SWITCHOFFSET(MAX(p.last_execution_time), '+00:00')"));
    }

    #[test]
    fn an_index_recommendation_script_names_its_table_and_columns() {
        let i = index_from_script(
            "CREATE NONCLUSTERED INDEX [nci_wi_tickets_8F2A] ON [shop].[support_tickets] ([account_id], [is_deleted] ASC) \
             INCLUDE ([status], [opened_at]) WITH (ONLINE = ON)",
        )
        .unwrap();
        assert_eq!(i.name.as_deref(), Some("nci_wi_tickets_8F2A"));
        assert_eq!((i.schema.as_str(), i.table.as_str()), ("shop", "support_tickets"));
        assert_eq!(i.columns, ["account_id", "is_deleted"]);
        assert_eq!(i.include, ["status", "opened_at"]);

        let d = index_from_script("DROP INDEX [ix_orders_legacy] ON [shop].[orders] WITH (ONLINE = ON);").unwrap();
        assert_eq!(d.name.as_deref(), Some("ix_orders_legacy"));
        assert_eq!((d.schema.as_str(), d.table.as_str()), ("shop", "orders"));
        assert!(d.columns.is_empty() && d.include.is_empty());

        assert_eq!(column_list("[a],[b, c] DESC, d"), ["a", "b, c", "d"]);
        assert!(index_from_script("EXEC sp_query_store_force_plan @query_id = 1, @plan_id = 2").is_none());
    }
}
