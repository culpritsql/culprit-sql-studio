pub(crate) use culprit_mssql_knowledge::query_store::reads::intervals::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::ReadError;
    use crate::{
        resources::test_support::FakeRead,
        value::{Rec, Val},
    };
    use culprit_model::UtcInstant;
    use culprit_protocol::CollectionStop;
    use culprit_protocol::collector_fleet::IntervalDiscoveryRequest;
    use culprit_protocol::{CollectionBudget, CollectionRequestFields, CollectionSubject, SelectionFields};
    fn row(id: i64, from: &str, until: &str) -> Rec {
        Rec::of(&[("id", Val::Int(id)), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))])
    }
    #[tokio::test]
    async fn capture_and_discovery_decode_identical_native_boundaries_without_approximating_them() {
        let from = "2026-11-10T06:00:00.1234567+00:00";
        let until = "2026-11-10T07:00:00.7654321+00:00";
        let request = CollectionRequestFields {
            subject: CollectionSubject::Database,
            selection: SelectionFields::<(), ()>::QueryHistory {
                from: UtcInstant::parse(from).unwrap(),
                until: UtcInstant::parse(until).unwrap(),
            },
            budget: CollectionBudget::default(),
        };
        let mut exact_io = FakeRead::new(vec![Ok(vec![row(17, from, until)])]);
        let expected = exact(&mut exact_io, request.selection.bounds().unwrap()).await.unwrap();
        let discovery = IntervalDiscoveryRequest {
            from: from.into(),
            until: until.into(),
            limit: 1,
            cursor: None,
            budget: CollectionBudget::default(),
        };
        let mut page_io = FakeRead::new(vec![Ok(vec![row(17, from, until)])]);
        assert_eq!(page(&mut page_io, &discovery, "2026-11-10T08:00:00Z", None).await.unwrap(), vec![expected]);
        assert!(!page_io.calls[0].sql.contains("2026-11-10"));
        assert_eq!(page_io.calls[0].limit, 2);
    }
    #[tokio::test]
    async fn cursor_values_stay_bound_and_query_failures_are_never_retried_as_another_layout() {
        let request = IntervalDiscoveryRequest {
            from: "2026-11-10T06:00:00Z".into(),
            until: "2026-11-10T08:00:00Z".into(),
            limit: 2,
            cursor: None,
            budget: CollectionBudget::default(),
        };
        let position = Position { end: "2026-11-10T07:00:00Z".into(), id: 17 };
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
        assert!(page(&mut io, &request, "2026-11-10T08:00:00Z", Some(&position)).await.is_err());
        assert_eq!(io.calls.len(), 1);
        assert!(io.calls[0].sql.contains("runtime_stats_interval_id>@P6"));
        assert!(!io.calls[0].sql.contains("2026-11-10"));
    }
}
