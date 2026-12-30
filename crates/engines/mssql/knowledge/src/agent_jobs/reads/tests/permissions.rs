use crate::agent_jobs::reads::fixture::{context_row, layout_rows, replies};
use crate::agent_jobs::reads::{bounded_budget, layout};
use crate::agent_jobs::report::present_report;
use crate::agent_jobs::{MssqlAgentAccess, MssqlAgentMetadataRecheck, MssqlAgentObject, MssqlAgentVisibility};
use crate::rights::SERVER_SERVICES;
use crate::row::{NativeRow, Val, integer, replace};
use crate::scan::areas::jobs::collect_from;
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_model::{SourceState, t};
use culprit_protocol::CollectionBudget;

fn native_layout(sysadmin: i64, server_permission: Val) -> Vec<NativeRow> {
    layout_rows()
        .iter()
        .map(|row| {
            let mut fields =
                vec![("is_sysadmin", Val::Int(sysadmin)), ("service_visibility", server_permission.clone())];
            if integer(row, "kind").unwrap() == 5 {
                fields.extend([
                    ("object_select", Val::Null),
                    ("msdb_access", Val::Null),
                    ("object_id", Val::Int(-305100784)),
                ]);
            }
            replace(row, &fields)
        })
        .collect()
}

#[tokio::test]
async fn a_native_server_grant_admits_services_with_null_object_select_without_extra_source_dispatch() {
    for sysadmin in [0, 1] {
        let mut inputs = replies();
        inputs[3] = Ok(native_layout(sysadmin, Val::Int(1)));
        inputs[9] = Ok(native_layout(sysadmin, Val::Int(1)));
        let mut io = FakeRead::new(inputs);
        let (read, _) =
            collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
        let read = read.unwrap();
        let service = read.metadata.capability(MssqlAgentObject::Services).unwrap();
        assert_eq!(service.access, MssqlAgentAccess::Available);
        assert_eq!(service.object_id.as_deref(), Some("-305100784"));
        assert!(service.columns_sha256.is_some());
        assert_eq!(read.metadata.recheck, MssqlAgentMetadataRecheck::Unchanged);
        assert_eq!(
            read.metadata.visibility,
            if sysadmin == 1 { MssqlAgentVisibility::Sysadmin } else { MssqlAgentVisibility::ExplicitSelect }
        );
        assert_eq!(io.queries(), 13);
        assert_eq!(io.closed, 1);
        assert_eq!(
            io.calls.iter().filter(|call| call.sql.contains("FROM sys.dm_server_services WHERE")).count(),
            2,
            "both existing context bounds retain their independently authorized service projection"
        );
        let points = read
            .observations
            .iter()
            .filter_map(|row| match &row.row {
                crate::agent_jobs::AgentRow::Context(point) => Some(point),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(points.len(), 2);
        assert!(points.iter().all(|point| !point.services.is_empty()));
    }
}

#[tokio::test]
async fn denied_or_null_server_permission_is_not_repaired_by_sysadmin_or_table_access() {
    for sysadmin in [0, 1] {
        for permission in [Val::Int(0), Val::Null] {
            let mut io = FakeRead::new(vec![Ok(native_layout(sysadmin, permission.clone()))]);
            let metadata = layout::read(&mut io, 3, 16).await.unwrap();
            let services = metadata.capability(MssqlAgentObject::Services).unwrap();
            assert_eq!(
                services.access,
                if permission == Val::Int(0) {
                    MssqlAgentAccess::PermissionDenied
                } else {
                    MssqlAgentAccess::Unreported
                }
            );
            assert!(services.columns_sha256.is_some(), "the permission gap is independent of the valid layout");
            assert!(
                layout::OBJECTS
                    .iter()
                    .filter(|object| **object != MssqlAgentObject::Services)
                    .all(|object| { metadata.available(*object) })
            );
            assert_eq!(io.queries(), 1, "no rescue permission query is dispatched");
        }
    }
}

#[tokio::test]
async fn a_missing_relevant_server_permission_column_cannot_become_available() {
    let rows = native_layout(1, Val::Int(1))
        .iter()
        .map(|row| {
            if integer(row, "kind").unwrap() != 5 {
                return row.clone();
            }
            NativeRow::of(
                &row.columns()
                    .filter(|(name, _)| *name != "service_visibility")
                    .map(|(name, value)| (name, value.clone()))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    let mut io = FakeRead::new(vec![Ok(rows)]);
    assert!(layout::read(&mut io, 3, 16).await.is_err());
    assert_eq!(io.queries(), 1);
}

#[tokio::test]
async fn msdb_objects_still_require_both_native_table_select_and_database_access() {
    for kind in 0..5 {
        for field in ["object_select", "msdb_access"] {
            for value in [Val::Int(1), Val::Int(0), Val::Null] {
                let rows = native_layout(0, Val::Null)
                    .iter()
                    .map(|row| {
                        if integer(row, "kind").unwrap() == kind {
                            replace(row, &[(field, value.clone())])
                        } else {
                            row.clone()
                        }
                    })
                    .collect();
                let mut io = FakeRead::new(vec![Ok(rows)]);
                let metadata = layout::read(&mut io, 3, 16).await.unwrap();
                assert_eq!(
                    metadata.capabilities[kind as usize].access,
                    match value {
                        Val::Int(1) => MssqlAgentAccess::Available,
                        Val::Int(0) => MssqlAgentAccess::PermissionDenied,
                        _ => MssqlAgentAccess::Unreported,
                    },
                    "native object {kind}, relevant permission {field}"
                );
                assert_eq!(io.queries(), 1);
            }
        }
    }
}

/// Agent hides the jobs of others in its procedures and in `sysjobs_view`. The read asks the tables, and those show every
/// row to a login that may select from them.
#[tokio::test]
async fn a_login_that_may_read_the_tables_has_every_job_like_an_administrator() {
    for sysadmin in [0, 1] {
        let mut inputs = replies();
        for layout in [3, 9] {
            inputs[layout] = Ok(native_layout(sysadmin, Val::Int(1)));
        }
        let mut io = FakeRead::new(inputs);
        let budget = bounded_budget(&CollectionBudget::upper_limits());
        let (read, _) = collect_from(&mut io, &budget, "fixture.invalid", 1433).await;
        let read = read.unwrap();
        for source in &read.sources {
            let whole = source.source != crate::sources::AGENT_HISTORY.name;
            assert_eq!(source.complete_scope, whole, "sysadmin {sysadmin}, {}", source.source);
        }
        let limits = present_report(&read.metadata, 5, true, false, vec![]).limitations;
        assert!(
            !limits.contains(&t!("view.mssql_agent_jobs.limit.visibility").into()),
            "sysadmin {sysadmin}: {limits:?}"
        );
    }
}

/// Without one of the tables nobody knows which jobs, steps or failures there are.
#[tokio::test]
async fn a_report_without_one_of_the_tables_says_that_missing_rows_prove_nothing() {
    for (kind, hidden) in [(0, true), (1, true), (2, true), (3, false), (4, false)] {
        let row = |row: &NativeRow| match integer(row, "kind").unwrap() {
            of if of == kind => replace(row, &[("object_select", Val::Int(0))]),
            _ => row.clone(),
        };
        let rows = native_layout(0, Val::Int(1)).iter().map(row).collect();
        let metadata = layout::read(&mut FakeRead::new(vec![Ok(rows)]), 3, 16).await.unwrap();
        let limits = present_report(&metadata, 5, true, false, vec![]).limitations;
        assert_eq!(limits.contains(&t!("view.mssql_agent_jobs.limit.visibility").into()), hidden, "table {kind}");
    }
}

/// The server shows the services for a right that the jobs don't need, so a login can have the jobs without them.
#[tokio::test]
async fn an_answer_without_the_services_keeps_the_jobs_and_names_the_right_that_shows_them() {
    let unread = [("servicename", Val::Null), ("service_status", Val::Null), ("started_with_offset", Val::Null)];
    let mut inputs = replies();
    for layout in [3, 9] {
        inputs[layout] = Ok(native_layout(1, Val::Int(0)));
    }
    for context in [5, 10] {
        inputs[context] = Ok(vec![replace(&context_row(), &unread)]);
    }
    let mut io = FakeRead::new(inputs);
    let (read, coverage) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    let read = read.unwrap();
    assert!(io.calls.iter().all(|call| !call.sql.contains("FROM sys.dm_server_services WHERE")));
    let [jobs, steps, _, context] = read.sources.as_slice() else { panic!("{:?}", read.sources) };
    for whole in [jobs, steps] {
        assert_eq!((whole.records, whole.complete_scope, &whole.missing_right), (1, true, &None), "{}", whole.source);
    }
    assert_eq!((context.state, context.records), (SourceState::Partial, 2), "when the service started is still there");
    let why = context.missing_rows_message().unwrap().render();
    assert_eq!(
        why,
        "The login doesn't have the right VIEW SERVER SECURITY STATE (SQL Server 2022+) or VIEW SERVER STATE (SQL Server \
         2012-2019, Azure SQL Managed Instance), which this read needs."
    );
    let said = coverage.outcomes().into_iter().find(|source| *source.source == *context.source).unwrap();
    assert!(said.reason_text().unwrap().ends_with(&why), "a scan says it too: {:?}", said.reason_text());
    // The statement asks for the same rights as the gap names.
    for (major, right) in [(16, &SERVER_SERVICES[0]), (15, &SERVER_SERVICES[1])] {
        let name = right.to_string();
        let name = name.split(" (").next().unwrap();
        assert!(layout::query(major).contains(&format!("HAS_PERMS_BY_NAME(NULL,NULL,N'{name}')")), "{major}");
    }
}

/// Without the activity nobody knows which jobs run. The jobs are there all the same, so their coverage names the right.
#[tokio::test]
async fn the_jobs_without_their_activity_name_the_right_that_shows_it() {
    for (kind, table) in [(3, "msdb.dbo.sysjobactivity"), (4, "msdb.dbo.syssessions")] {
        let hidden = |row: &NativeRow| match integer(row, "kind").unwrap() {
            of if of == kind => replace(row, &[("object_select", Val::Int(0))]),
            _ => row.clone(),
        };
        let mut inputs = replies();
        for layout in [3, 9] {
            inputs[layout] = Ok(native_layout(0, Val::Int(1)).iter().map(hidden).collect());
        }
        if kind == 4 {
            let unread = [("session_id", Val::Null), ("agent_started_without_offset", Val::Null)];
            for context in [5, 10] {
                inputs[context] = Ok(vec![replace(&context_row(), &unread)]);
            }
        }
        let mut io = FakeRead::new(inputs);
        let budget = bounded_budget(&CollectionBudget::upper_limits());
        let (read, _) = collect_from(&mut io, &budget, "fixture.invalid", 1433).await;
        let read = read.unwrap();
        assert!(io.calls.iter().all(|call| !call.sql.contains("JOIN msdb.dbo.sysjobactivity")), "{table}");
        let jobs = &read.sources[0];
        assert_eq!((jobs.state, jobs.records), (SourceState::Partial, 1), "{table}");
        assert!(jobs.is_valid(), "{table}");
        let why = jobs.missing_rows_message().unwrap().render();
        assert!(why.contains(&format!("SELECT ON {table}")), "{why}");
        assert_eq!(read.sources[1].missing_right, None, "the steps need another table");
    }
}

#[test]
fn service_permission_uses_the_existing_native_major_version_policy() {
    let old = layout::query(15);
    assert!(old.contains("HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW SERVER STATE') AS service_visibility"));
    assert!(!old.contains("VIEW SERVER SECURITY STATE"));
    for major in [16, 17] {
        assert!(
            layout::query(major)
                .contains("HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW SERVER SECURITY STATE') AS service_visibility")
        );
    }
}

#[tokio::test]
async fn the_columns_say_the_same_in_any_order_and_the_server_needs_no_memory_for_them() {
    let mut reversed = layout_rows();
    reversed.reverse();
    let mut layouts = Vec::new();
    for rows in [layout_rows(), reversed] {
        let mut io = FakeRead::new(vec![Ok(rows)]);
        layouts.push(layout::read(&mut io, 3, 16).await.unwrap());
        let sent = &io.calls[0].sql;
        assert!(sent.ends_with("OPTION(MAXDOP 1,LOOP JOIN)") && !sent.contains("ORDER BY"), "{sent}");
    }
    assert_eq!(layouts[0], layouts[1]);
}
