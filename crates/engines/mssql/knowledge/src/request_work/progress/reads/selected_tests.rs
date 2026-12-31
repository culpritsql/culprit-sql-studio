use super::*;
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
use crate::request_work::execution_profile::MAX_EXECUTION_PROFILE_ROWS;
use crate::request_work::progress::reads::selected::{SelectedProfiles, decode, read};
use crate::request_work::progress::reads::sql;
use crate::row::{Val, replace};
use crate::session::SqlServerSession;

#[test]
fn both_projection_modes_share_native_request_ownership_while_thread_mode_retains_native_rows_and_mars_selection() {
    let nodes = sql::profiles();
    let threads = sql::profiles_for(sql::ProfileProjection::Threads { limit: 16 });
    for predicate in [
        "r.session_id=@P1",
        "r.request_id=@P2",
        "r.database_id=DB_ID() AND r.database_id=@P9",
        "CAST(s.login_time AS datetime2(7))=CONVERT(datetime2(7),@P3,126)",
        "CAST(r.start_time AS datetime2(7))=CONVERT(datetime2(7),@P4,126)",
        "r.sql_handle=CONVERT(varbinary(64),@P5,2)",
        "r.plan_handle=CONVERT(varbinary(64),@P6,2)",
        "r.statement_start_offset=@P7 AND r.statement_end_offset=@P8",
        "THEN 'guard' ELSE 'profile' END AS row_kind",
    ] {
        assert!(nodes.contains(predicate) && threads.contains(predicate), "{predicate}");
    }
    assert!(nodes.contains("SUM(p.row_count)") && nodes.contains("GROUP BY p.node_id"));
    assert!(!threads.contains("SUM(") && !threads.contains("GROUP BY"));
    assert!(
        threads.contains("TOP(17)")
            && threads.contains("p.thread_id")
            && threads.contains("p.task_address")
            && threads.contains("p.actual_read_row_count")
    );
    assert!(threads.contains("ar.database_id=DB_ID() AND ar.request_id=@P2"));
    assert!(
        nodes.contains("ar.database_id=DB_ID()) AS request_count"),
        "ordinary one-session MARS refusal stays strict"
    );
}
#[tokio::test]
async fn held_profile_read_uses_original_nine_bound_parameters_and_final_guard_even_when_empty() {
    let mut io = crate::activity::reads::held::current_request_work_fixture::io(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:00Z",
            Some("READ_WRITE"),
        )]),
        Ok(vec![crate::activity::reads::held::current_execution_profile_fixture::guard()]),
    ]);
    let owner = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let original =
        Check::decode(&crate::activity::reads::held::current_request_work_fixture::point("2020-01-01T06:00:00.1Z"))
            .unwrap();
    let (_, plan) = original.identities(&original).unwrap();
    let plan = plan.unwrap();
    // More rows than the answer has room for would be cut without a word, and none would look like a plan without work.
    for limit in [0, MAX_EXECUTION_PROFILE_ROWS + 1] {
        assert!(read(&mut io, &owner, &original, &plan, limit).await.is_err(), "{limit}");
    }
    assert_eq!(io.inner.calls.len(), 3);
    let observed = read(&mut io, &owner, &original, &plan, 16).await.unwrap();
    let SelectedProfiles::Observed(observed) = observed else { panic!() };
    assert!(observed.rows.is_empty());
    assert_eq!(io.inner.calls[3].parameters.len(), 9);
    assert_eq!(io.inner.calls[3].limit, 18);
    assert_eq!(io.queries(), 4);
}
#[tokio::test]
async fn missing_guard_native_scope_or_changed_native_request_cannot_hide_behind_empty_profile_rows() {
    for defect in ["guard", "scope", "role", "generation", "clock", "absent"] {
        let original =
            Check::decode(&crate::activity::reads::held::current_request_work_fixture::point("2020-01-01T06:00:00.1Z"))
                .unwrap();
        let changed = match defect {
            "scope" => replace(
                &crate::activity::reads::held::current_execution_profile_fixture::guard(),
                &[("selected_database_id", Val::Int(9))],
            ),
            "role" => replace(
                &crate::activity::reads::held::current_execution_profile_fixture::guard(),
                &[("database_updateability", Val::Text("READ_ONLY".into()))],
            ),
            "generation" => replace(
                &crate::activity::reads::held::current_execution_profile_fixture::guard(),
                &[("checked_request_generation", Val::Text("2020-01-01T05:59:01.0030000".into()))],
            ),
            "clock" => replace(
                &crate::activity::reads::held::current_execution_profile_fixture::guard(),
                &[("profiles_observed_from", Val::Text("2020-01-01T05:59:59Z".into()))],
            ),
            "absent" => replace(
                &crate::activity::reads::held::current_execution_profile_fixture::guard(),
                &[("checked_request_id", Val::Null), ("request_count", Val::Int(0))],
            ),
            _ => crate::activity::reads::held::current_execution_profile_fixture::guard(),
        };
        let mut io = crate::activity::reads::held::current_request_work_fixture::io(vec![
            Ok(vec![metadata()]),
            Ok(vec![epoch(100)]),
            Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
                "2020-01-01T06:00:00Z",
                Some("READ_WRITE"),
            )]),
        ]);
        let owner = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let result = decode(&owner, &original, 16, if defect == "guard" { vec![] } else { vec![changed] });
        if matches!(defect, "generation" | "absent") {
            assert!(matches!(result.unwrap(), SelectedProfiles::Unavailable(_)));
        } else {
            assert!(result.is_err(), "{defect}");
        }
    }
}
