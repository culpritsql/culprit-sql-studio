use super::*;
use crate::reads::{
    ReadRow,
    capture::progress::test_support::{stage as stage_row, statement as statement_row},
    testing::Read,
};
use culprit_model::Counter;
use culprit_model::{
    DatabaseIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
    time::canonical_time,
};
use culprit_protocol::{SourcePartition, request_work::RequestOrigin};

const SHOP: Names<'static> =
    Names { database: "shop", flavor: Flavor::Mysql, spelling: &crate::names::Spelling::Stored };

fn request() -> MysqlCurrentRequestWork {
    MysqlCurrentRequestWork {
        thread_id: "107".into(),
        statement_event_id: "3".into(),
        timer_start_ps: "4".into(),
        timer_wait_ps: None,
        rows_examined: None,
        rows_sent: None,
        created_tmp_tables: None,
        created_tmp_disk_tables: None,
        sort_merge_passes: None,
        stage: MysqlStageObservation::NotObserved,
    }
}

#[test]
fn current_statement_counters_use_the_shared_native_actor_projection_and_preserve_exact_unknown_and_zero() {
    crate::reads::testing::complete(async {
        let mut io = Read::with(vec![Ok(vec![statement_row(&[])])]);
        let StatementRead::Observed(point) =
            super::statement(&mut io, 7, SHOP, true, 16 * 1024, culprit_mysql_portable::PROFILE.grammar())
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(point.observation.actor.session.generation, "107");
        assert_eq!(point.observation.work.rows_examined, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(point.observation.work.rows_sent, Some(Counter::new(0)));
        assert!(point.observation.work.sort_merge_passes.is_none());
        assert_eq!(
            point.observation.statement_identity,
            crate::activity::activity_statement_identity(
                &point.observation.actor.session,
                point.observation.actor.request.as_ref().unwrap()
            )
            .unwrap()
        );
        let (sql, parameters, limit) = &io.queries[0];
        assert!(sql.contains("e.EVENT_ID AS event_id") && sql.contains("e.TIMER_START AS timer_start"));
        assert!(sql.contains("t.PROCESSLIST_ID=?") && sql.contains("t.PROCESSLIST_DB=CAST(? AS BINARY)"));
        assert!(sql.contains("NOT LIKE '%/* culprit:%'"));
        assert!(!sql.contains("ORDER BY") && !sql.contains("GROUP BY"));
        assert_eq!(*limit, 2);
        assert_eq!(parameters.len(), 3);
        assert!(io.live_plans().is_empty());
    });
}

#[test]
fn current_stage_requires_the_native_statement_parent_not_a_matching_thread_or_name() {
    crate::reads::testing::complete(async {
        for changes in [
            vec![("nesting_event_id", 99u64.into())],
            vec![("thread_id", 108u64.into())],
            vec![("nesting_event_type", "STAGE".into())],
            vec![("nesting_event_id", Value::Null)],
        ] {
            let mut io = Read::with(vec![Ok(vec![stage_row(&changes)])]);
            assert_eq!(
                super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.unwrap(),
                MysqlStageObservation::Unlinked
            );
        }
        let mut io = Read::with(vec![Ok(vec![stage_row(&[("end_event_id", 5u64.into())])])]);
        assert_eq!(
            super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.unwrap(),
            MysqlStageObservation::NotObserved
        );
        let mut io = Read::with(vec![Ok(vec![])]);
        assert_eq!(
            super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.unwrap(),
            MysqlStageObservation::NotObserved
        );
    });
}

#[test]
fn untimed_native_stage_and_zero_work_estimate_are_preserved_without_a_completion_or_timer_order_claim() {
    crate::reads::testing::complete(async {
        let mut io = Read::with(vec![Ok(vec![stage_row(&[
            ("timer_wait_ps", Value::Null),
            ("work_completed", 9u64.into()),
            ("work_estimated", 0u64.into()),
        ])])]);
        let MysqlStageObservation::Observed { event } =
            super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.unwrap()
        else {
            panic!()
        };
        assert!(event.timer_start_ps.is_none() && event.timer_wait_ps.is_none());
        assert_eq!(event.work_completed, Some(Counter::new(9)));
        assert_eq!(event.work_estimated, Some(Counter::new(0)));
        let mut io = Read::with(vec![Ok(vec![stage_row(&[("timer_start_ps", 1u64.into())])])]);
        assert!(matches!(
            super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.unwrap(),
            MysqlStageObservation::Observed { .. }
        ));
    });
}

#[test]
fn unsupported_stage_work_columns_are_never_queried_or_substituted_by_mariadb_percentages() {
    crate::reads::testing::complete(async {
        for (flavor, version, available) in [
            (Flavor::Mysql, "5.7.4", false),
            (Flavor::Mysql, "5.7.5", true),
            (Flavor::Mariadb, "11.8.9-MariaDB", false),
        ] {
            let mut io = Read::with(vec![Ok(vec![])]);
            super::stage(&mut io, &request(), flavor, version).await.unwrap();
            let sql = &io.queries[0].0;
            assert_eq!(sql.contains("WORK_COMPLETED AS work_completed"), available);
            assert_eq!(sql.contains("NULL AS work_completed"), !available);
            assert!(!sql.contains("PROCESSLIST") && !sql.contains("UPDATE"));
            assert!(sql.contains("NESTING_EVENT_TYPE AS nesting_event_type"));
            assert_eq!(io.queries.len(), 1);
        }
    });
}

#[test]
fn malformed_counters_and_duplicate_points_fail_without_scalar_or_zero_fallbacks() {
    crate::reads::testing::complete(async {
        for row in [
            statement_row(&[("created_tmp_tables", Value::Double(1.0))]),
            statement_row(&[("created_tmp_disk_tables", Value::Int(-1))]),
            statement_row(&[("rows_examined", "1.5".into())]),
        ] {
            let mut io = Read::with(vec![Ok(vec![row])]);
            assert!(
                super::statement(&mut io, 7, SHOP, true, 16 * 1024, culprit_mysql_portable::PROFILE.grammar())
                    .await
                    .is_err()
            );
            assert_eq!(io.queries.len(), 1);
        }
        let mut io = Read::with(vec![Ok(vec![statement_row(&[]), statement_row(&[])])]);
        assert!(
            super::statement(&mut io, 7, SHOP, true, 16 * 1024, culprit_mysql_portable::PROFILE.grammar())
                .await
                .is_err()
        );
        let mut io = Read::with(vec![Ok(vec![stage_row(&[]), stage_row(&[])])]);
        assert!(super::stage(&mut io, &request(), Flavor::Mysql, "8.4.0").await.is_err());
    });
}

#[test]
fn foreign_schema_is_unavailable_and_oversized_sql_does_not_discard_native_work_or_request_identity() {
    crate::reads::testing::complete(async {
        let mut io = Read::with(vec![Ok(vec![statement_row(&[("request_db", "foreign".into())])])]);
        assert!(matches!(
            super::statement(&mut io, 7, SHOP, true, 16 * 1024, culprit_mysql_portable::PROFILE.grammar())
                .await
                .unwrap(),
            StatementRead::Foreign
        ));
        let mut io =
            Read::with(vec![Ok(vec![statement_row(&[("sql_text", Value::Null), ("sql_text_bytes", 1000u64.into())])])]);
        let StatementRead::Observed(point) =
            super::statement(&mut io, 7, SHOP, true, 100, culprit_mysql_portable::PROFILE.grammar()).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(
            point.observation.statement,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
        );
        assert_eq!(point.observation.work.created_tmp_tables, Some(Counter::new(1)));
    });
}

#[test]
fn zero_native_statement_timer_origin_does_not_require_a_duration_or_become_a_utc_clock() {
    crate::reads::testing::complete(async {
        let mut io =
            Read::with(vec![Ok(vec![statement_row(&[("timer_start", 0u64.into()), ("elapsed_ps", Value::Null)])])]);
        let StatementRead::Observed(point) =
            super::statement(&mut io, 7, SHOP, true, 16 * 1024, culprit_mysql_portable::PROFILE.grammar())
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(point.observation.work.timer_start_ps, "0");
        assert!(point.observation.work.timer_wait_ps.is_none());
        assert_eq!(point.observation.actor.request.as_ref().unwrap().generation, "0");
        assert_eq!(
            point.observation.observed_at,
            canonical_time(crate::reads::capture::progress::test_support::POINT).unwrap()
        );
        assert!(point.observation.is_valid());
    });
}

fn point_with(changes: &[(&str, Value)]) -> StatementPoint {
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    let StatementRead::Observed(point) = decode(&statement_row(changes), "shop", true, 16 * 1024, grammar).unwrap()
    else {
        panic!("{changes:?}")
    };
    *point
}

/// The list of sessions can still have the statement before. An event has its own text.
#[test]
fn a_text_of_the_list_needs_an_earlier_look_at_the_same_statement() {
    let listed = || point_with(&[("is_listed", 1u64.into())]);
    let before = listed().observation;
    let target = DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 3306, None).into();
    let look = RequestOrigin {
        target: &target,
        partition: &SourcePartition::Target,
        database_writable: None,
        observed_at: &before.observed_at,
        actor: &before.actor,
        statement_identity: Some(&before.statement_identity),
        code: None,
    };
    for (mut point, earlier, is_shown) in
        [(listed(), None, false), (listed(), Some(look), true), (point_with(&[]), None, true)]
    {
        point.comes_after(earlier);
        assert_eq!((point.sql.is_some(), point.observation.statement.shown_text().is_some()), (is_shown, is_shown));
    }
}

#[test]
fn a_statement_that_just_ends_keeps_the_text_that_it_had() {
    let no_text = [("sql_text", Value::Null), ("sql_text_bytes", Value::Null)];
    let sql = "SELECT 7 FROM orders";
    let other = [("sql_text", sql.into()), ("sql_text_bytes", (sql.len() as u64).into())];
    let mut point = point_with(&[]);
    let first = point.sql.clone();
    point.seen_again(point_with(&no_text));
    assert!(first.is_some() && point.sql == first && point.observation.statement.shown_text().is_some());
    point.seen_again(point_with(&other));
    assert_eq!(point.sql.as_deref(), Some(sql));
    assert_eq!(point.observation.statement.shown_text().as_deref(), Some("SELECT ? FROM orders"));
}
