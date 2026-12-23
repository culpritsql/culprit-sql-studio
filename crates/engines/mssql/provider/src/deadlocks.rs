pub(crate) use culprit_mssql_knowledge::deadlock_history::reads::*;

#[cfg(test)]
mod database;
#[cfg(test)]
pub(crate) mod native;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod system_health;
#[cfg(test)]
use crate::read::invalid_data;
#[cfg(test)]
use culprit_model::{MeasurementScope, Result, t};
#[cfg(test)]
pub(crate) use database::tests as database_test_support;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        read::ReadResult,
        resources::test_support::FakeRead,
        value::{Rec, Val},
    };

    use crate::plan_fixture::deadlocks::event;

    pub(crate) fn file_row(at: &str, xml: &str) -> Rec {
        Rec::of(&[
            ("file_name", Val::Text("/var/opt/mssql/log/system_health_0_134388425128000000.xel".into())),
            ("file_offset", Val::Int(512)),
            ("at", Val::Text(at.into())),
            ("event_xml", Val::Text(xml.into())),
        ])
    }

    fn scan_configuration() -> Rec {
        crate::resources::test_support::replace(
            &culprit_mssql_knowledge::deadlock_history::reads::system_health::fixture::configuration(),
            &[("observed_at", Val::Text("2026-10-11T12:10:00Z".into()))],
        )
    }

    fn recent_reader(file_events: ReadResult<Vec<Rec>>, final_configuration: Rec) -> FakeRead {
        FakeRead::new(vec![
            Ok(vec![Rec::of(&[
                ("edition", Val::Int(3)),
                ("db", Val::Text("shop".into())),
                ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
            ])]),
            Ok(vec![scan_configuration()]),
            file_events,
            Ok(vec![final_configuration]),
        ])
    }

    #[tokio::test]
    async fn configured_file_history_keeps_fractional_events_and_unresolved_membership_without_database_grading() {
        let a = "2026-10-11T12:05:01.1234567Z";
        let b = "2026-10-11T12:05:01.1234568Z";
        let unnamed = event(b).replace(r#" currentdbname="shop""#, "");
        let mut io = recent_reader(Ok(vec![file_row(a, &event(a)), file_row(b, &unnamed)]), scan_configuration());
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Server));
        assert_eq!(report.deadlocks.len(), 2);
        assert_ne!(report.deadlocks[0].id, report.deadlocks[1].id);
        assert!(
            report.deadlocks.iter().any(|graph| { graph.processes.iter().all(|process| process.database.is_none()) })
        );
        assert!(report.recent_only && report.note.is_some());
        assert_eq!(io.calls.len(), 4);
        assert!(
            io.calls
                .iter()
                .all(|call| !call.sql.contains("dm_xe_session_targets") && !call.sql.contains("target_data"))
        );
        assert_eq!(io.closed, 0, "scan caller retains close ownership");
    }

    #[tokio::test]
    async fn database_scoped_session_owns_report_scope_even_when_graph_database_names_are_missing() {
        use super::database::tests::{configuration, event, target};
        let server = Rec::of(&[
            ("edition", Val::Int(5)),
            ("db", Val::Text("shop".into())),
            ("observed_at", Val::Text("2020-01-01T07:00:00Z".into())),
        ]);
        let mut io =
            FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![configuration()]), Ok(vec![target(&[event(1)])])]);
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Database));
        assert_eq!(report.deadlocks.len(), 1);
        assert!(report.deadlocks[0].processes.iter().all(|process| process.database.is_none()));
        assert_eq!(io.calls.len(), 3);
        assert_eq!(io.closed, 0, "the caller still owns close");

        let mut io = FakeRead::new(vec![Ok(vec![server]), Err(invalid_data().into())]);
        let unavailable = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(unavailable.scope, None);
        assert!(unavailable.deadlocks.is_empty());
        assert!(unavailable.note.is_some());
        assert_eq!(io.calls.len(), 2, "an unavailable database source has no server-wide fallback");
    }

    #[tokio::test]
    async fn database_report_requires_an_active_intact_target_before_showing_empty_recent_history() {
        use super::database::tests::{configuration, ring, target};
        let server = Rec::of(&[
            ("edition", Val::Int(5)),
            ("db", Val::Text("shop".into())),
            ("observed_at", Val::Text("2020-01-01T07:00:00Z".into())),
        ]);
        let mut missing = FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![])]);
        let report = recent(&mut missing, 1.0).await.unwrap();
        assert_eq!(report.scope, None);
        assert!(report.note.unwrap().contains(&t!("provider.mssql.deadlocks.session_required")));
        assert_eq!(missing.calls.len(), 2);

        for (row, scope) in [(ring(&[], 0, 1), None), (target(&[]), Some(MeasurementScope::Database))] {
            let mut io = FakeRead::new(vec![Ok(vec![server.clone()]), Ok(vec![configuration()]), Ok(vec![row])]);
            let report = recent(&mut io, 1.0).await.unwrap();
            assert_eq!(report.scope, scope);
            assert!(report.recent_only && report.deadlocks.is_empty());
        }
    }

    #[tokio::test]
    async fn unavailable_relative_or_changed_file_configuration_does_not_claim_empty_server_history() {
        use crate::resources::test_support::replace;
        for configuration in
            [vec![], vec![replace(&scan_configuration(), &[("file_path", Val::Text("system_health.xel".into()))])]]
        {
            let mut io = FakeRead::new(vec![
                Ok(vec![Rec::of(&[
                    ("edition", Val::Int(3)),
                    ("db", Val::Text("shop".into())),
                    ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
                ])]),
                Ok(configuration),
            ]);
            let report = recent(&mut io, 1.0).await.unwrap();
            assert_eq!(report.scope, None);
            assert!(report.deadlocks.is_empty() && report.note.is_some());
            assert_eq!(io.calls.len(), 2, "no ring/runtime path fallback");
        }
        let mut io = recent_reader(Ok(vec![]), replace(&scan_configuration(), &[("event_session_id", Val::Int(2))]));
        let changed = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(changed.scope, None);
        assert!(changed.deadlocks.is_empty() && changed.note.is_some());
        assert_eq!(io.calls.len(), 4);
    }

    #[tokio::test]
    async fn recent_deadlock_refusals_show_only_classified_parser_diagnostics() {
        use crate::resources::test_support::replace;
        let xml = "<RingBufferTarget>\n<private-event-sample></wrong></RingBufferTarget>";
        let server = Rec::of(&[
            ("edition", Val::Int(5)),
            ("db", Val::Text("sample".into())),
            ("observed_at", Val::Text("2026-10-11T12:10:00Z".into())),
        ]);
        let target = database::tests::target_xml(xml);
        let mut io =
            FakeRead::new(vec![Ok(vec![server]), Ok(vec![database::tests::configuration()]), Ok(vec![target])]);
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, None);
        let wire = serde_json::to_string(&report).unwrap();
        let note = report.note.unwrap();
        assert!(note.starts_with(&database_session_unreadable(&invalid_data())));
        assert!(note.ends_with("mismatched XML tags at line 2, column 23"), "{note}");
        assert!(!wire.contains("private-event-sample"));

        let xml = "<deadlock>\n<private-file-event></wrong></deadlock>";
        let row = replace(
            &file_row("2026-10-11T12:05:01Z", xml),
            &[("file_name", Val::Text("/logs/private-file-marker/health.xel".into()))],
        );
        let mut io = recent_reader(Ok(vec![row]), scan_configuration());
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, None);
        let wire = serde_json::to_string(&report).unwrap();
        let note = report.note.unwrap();
        assert!(note.starts_with(&t!("provider.mssql.deadlocks.configured_file_unavailable")));
        assert!(note.ends_with("mismatched XML tags at line 2, column 21"), "{note}");
        assert!(!wire.contains("private-file-event") && !wire.contains("private-file-marker"));
    }

    #[tokio::test]
    async fn successful_empty_file_history_has_observed_server_scope_without_proving_retention() {
        let mut io = recent_reader(Ok(vec![]), scan_configuration());
        let report = recent(&mut io, 1.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Server));
        assert!(report.deadlocks.is_empty() && report.recent_only && report.note.is_some());
        assert_eq!(io.calls.len(), 4);
    }

    #[tokio::test]
    async fn recent_refuses_invalid_and_out_of_range_windows_without_clamping() {
        for invalid_hours in [0.0, 0.5, -1.0, f64::NAN, f64::INFINITY, 24.0 * 30.0 + 1.0] {
            let mut io = FakeRead::new(vec![]);
            let err = recent(&mut io, invalid_hours)
                .await
                .expect_err("out-of-range deadlock window must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "hours={invalid_hours}");
            assert!(io.calls.is_empty(), "invalid window must fail before querying");
        }
    }
}

#[cfg(test)]
mod native_tests;
