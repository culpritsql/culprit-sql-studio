use super::*;
#[cfg(test)]
use crate::reads::testing::Read;
use crate::reads::{native::error_log::context::tests as instance_rows, session::Rec};
#[cfg(test)]
use culprit_model::Counter;
#[cfg(test)]
use culprit_model::Error;

#[cfg(test)]
fn decode(kind: GroupKind, row: &Rec, context: &Context) -> Result<MysqlGroupReplicationPoint> {
    decode_point(kind, row, context.metadata.group_id.as_deref(), &context.instance.resource.native.id)
}
pub const GROUP: &str = "aaaaaaaa-0000-4000-8000-000000000001";
pub fn layout() -> Vec<Rec> {
    GroupLayout::known()
        .map(|(table, column)| {
            Rec::from_values(vec![("table_name", Value::from(table)), ("column_name", Value::from(column))])
        })
        .collect()
}
/// What a server says that doesn't have the plugin.
pub fn no_group(at: &str) -> Rec {
    Rec::from_values(vec![
        ("server_uuid", Value::from(instance_rows::UUID)),
        ("plugin_status", Value::Null),
        ("group_id", Value::Null),
        ("observed_at", Value::from(at)),
    ])
}
pub fn context_rows(at: &str) -> Vec<Result<Vec<Rec>>> {
    vec![
        Ok(vec![instance_rows::platform_at("8.4.7", true, at)]),
        Ok(vec![Rec::from_values(vec![
            ("server_uuid", Value::from(instance_rows::UUID)),
            ("plugin_status", Value::from("ACTIVE")),
            ("group_id", Value::from(GROUP)),
            ("observed_at", Value::from(at)),
        ])]),
        Ok(vec![instance_rows::process(10000, 100)]),
        Ok(layout()),
    ]
}
pub fn member() -> Rec {
    Rec::from_values(vec![
        ("observer_id", Value::from(instance_rows::UUID)),
        ("group_id", Value::from(GROUP)),
        ("member_id", Value::from(instance_rows::UUID)),
        ("channel", Value::from("group_replication_applier")),
        ("observed_at", Value::from("2026-11-13T10:00:00.123457Z")),
        ("member_address", Value::from("db1:3306")),
        ("member_state", Value::from("ONLINE")),
        ("member_role", Value::from("PRIMARY")),
        ("member_version", Value::from("8.4.7")),
    ])
}
pub fn statistics() -> Rec {
    Rec::from_values(vec![
        ("observer_id", Value::from(instance_rows::UUID)),
        ("group_id", Value::from(GROUP)),
        ("member_id", Value::from(instance_rows::UUID)),
        ("channel", Value::from("group_replication_applier")),
        ("observed_at", Value::from("2026-11-13T10:00:00.123457Z")),
        ("view_id", Value::from("view-original")),
        ("certification_queue", Value::UInt(0)),
        ("checked", Value::UInt(u64::MAX)),
        ("conflicts", Value::UInt(9007199254740993)),
        ("rows_validating", Value::Null),
        ("applier_queue", Value::UInt(3)),
        ("remote_applied", Value::UInt(5)),
        ("local_proposed", Value::UInt(7)),
        ("local_rollback", Value::UInt(1)),
    ])
}
pub fn frame() -> Vec<Result<Vec<Rec>>> {
    let mut replies = context_rows("2026-11-13T10:00:00.123456Z");
    replies.extend([Ok(vec![member()]), Ok(vec![statistics()])]);
    replies.extend(context_rows("2026-11-13T10:00:00.123458Z"));
    replies
}
#[test]
fn native_member_identity_role_and_exact_gauges_totals_keep_null_zero_and_wide_u64() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(context_rows("2026-11-13T10:00:00.123456Z"));
        let (context, _) = super::context(&mut reader).await.unwrap();
        let point = decode(GroupKind::Members, &member(), &context).unwrap();
        let MysqlGroupReplicationPoint::Member(member) = point else { panic!() };
        assert_eq!(member.role.as_deref(), Some("PRIMARY"));
        assert_eq!(member.state, "ONLINE");
        assert_eq!(member.address.as_deref(), Some("db1:3306"));
        let MysqlGroupReplicationPoint::Statistics(stats) =
            decode(GroupKind::Statistics, &statistics(), &context).unwrap()
        else {
            panic!()
        };
        assert_eq!(stats.checked, Some(Counter::new(u64::MAX)));
        assert_eq!(stats.conflicts, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(stats.certification_queue, Some(Counter::new(0)));
        assert_eq!(stats.rows_validating, None);
    });
}
#[test]
fn product_and_version_are_observed_before_mysql_plugin_or_layout_sql() {
    crate::reads::testing::complete(async {
        for version in ["11.8.0-MariaDB", "5.7.16"] {
            let mut reader = Read::with(vec![Ok(vec![instance_rows::platform(version, true)])]);
            assert_eq!(super::context(&mut reader).await.err().unwrap().code, ErrorCode::Unsupported);
            assert_eq!(reader.queries.len(), 1);
        }
    });
}
#[test]
fn a_server_without_a_group_is_asked_nothing_about_its_members() {
    const AT: &str = "2026-11-13T10:00:00.123456Z";
    let says =
        |plugin: Value, group: Value| no_group(AT).with_fields(&[("plugin_status", plugin), ("group_id", group)]);
    crate::reads::testing::complete(async {
        for (instrumented, configuration) in [
            (true, no_group(AT)),
            // Without its instruments a server shows no name of a group. The plugin alone would be enough to have one.
            (false, no_group(AT)),
            (true, says(Value::from("DISABLED"), Value::from(GROUP))),
            (true, says(Value::from("ACTIVE"), Value::from(""))),
        ] {
            let mut rows = context_rows(AT);
            rows[0] = Ok(vec![instance_rows::platform_at("8.4.7", instrumented, AT)]);
            rows[1] = Ok(vec![configuration]);
            let mut reader = Read::with(rows);
            let (context, _) = super::context(&mut reader).await.unwrap();
            let observed = super::read(&mut reader, &context, 128).await.unwrap();
            assert_eq!(reader.queries.len(), 3);
            assert!(observed.rows.is_empty());
            let states: Vec<_> = observed.coverage.iter().map(|source| source.state).collect();
            assert_eq!(states, [culprit_model::SourceState::NotApplicable; 2]);
        }
    });
}
#[test]
fn a_server_that_keeps_no_list_of_its_group_names_the_setting() {
    crate::reads::testing::complete(async {
        let mut rows = context_rows("2026-11-13T10:00:00.123456Z");
        rows[0] = Ok(vec![instance_rows::platform("8.4.7", false)]);
        let mut reader = Read::with(rows);
        let error = super::context(&mut reader).await.err().unwrap();
        let refusal = error.diagnostic().and_then(|found| found.refusal.clone());
        assert_eq!(refusal, Some(SourceRefusal::switched_off("performance_schema")));
        assert_eq!(reader.queries.len(), 2);
    });
}
/// As MySQL 8.0.46 answers after a start, until somebody runs START GROUP_REPLICATION.
#[test]
fn a_server_that_has_not_joined_since_its_start_is_the_member_without_an_id() {
    crate::reads::testing::complete(async {
        let (context, _) = super::context(&mut Read::with(context_rows("2026-11-13T10:00:00.123456Z"))).await.unwrap();
        let row = member().with_fields(&[
            ("member_id", Value::from("")),
            ("member_address", Value::Null),
            ("member_state", Value::from("OFFLINE")),
            ("member_role", Value::from("")),
            ("member_version", Value::from("")),
        ]);
        let MysqlGroupReplicationPoint::Member(member) = decode(GroupKind::Members, &row, &context).unwrap() else {
            panic!()
        };
        assert_eq!((member.member_id.as_str(), member.state.as_str()), (instance_rows::UUID, "OFFLINE"));
        assert_eq!((member.address, member.role, member.version), (None, None, None));
        let row = statistics().with_fields(&[("member_id", Value::from("")), ("view_id", Value::from(""))]);
        let point = decode(GroupKind::Statistics, &row, &context).unwrap();
        assert_eq!(point.member_id(), instance_rows::UUID);
    });
}
#[test]
fn optional_native_layout_columns_are_not_compiled_and_never_filled_from_role_or_totals() {
    crate::reads::testing::complete(async {
        let mut rows = context_rows("2026-11-13T10:00:00.123456Z");
        let retained = layout()
            .into_iter()
            .filter(|row| {
                !matches!(
                    text(row, "column_name").unwrap().as_str(),
                    "MEMBER_ROLE" | "MEMBER_VERSION" | "COUNT_TRANSACTIONS_REMOTE_APPLIED"
                )
            })
            .collect();
        rows[3] = Ok(retained);
        let (context, _) = super::context(&mut Read::with(rows)).await.unwrap();
        let sql = context.layout.query(GroupKind::Members);
        assert!(sql.contains("NULL AS member_role"));
        assert!(!sql.contains("MEMBER_ROLE AS"));
        assert!(context.layout.query(GroupKind::Statistics).contains("NULL AS remote_applied"));
        for sql in [sql, context.layout.query(GroupKind::Statistics)] {
            assert!(sql.ends_with("LIMIT ?"));
            assert!(!sql.contains("JOIN"));
            assert!(!sql.contains("TRANSACTIONS_COMMITTED_ALL_MEMBERS"));
        }
    });
}
#[test]
fn foreign_observer_group_malformed_native_id_duplicate_points_or_fractional_counts_refuse() {
    crate::reads::testing::complete(async {
        let (context, _) = super::context(&mut Read::with(context_rows("2026-11-13T10:00:00.123456Z"))).await.unwrap();
        for (field, value) in [
            ("observer_id", Value::from(GROUP)),
            ("group_id", Value::from(instance_rows::UUID)),
            ("member_id", Value::from("not-uuid")),
            ("checked", Value::from("1.5")),
        ] {
            let row = statistics().with_fields(&[(field, value)]);
            assert!(decode(GroupKind::Statistics, &row, &context).is_err(), "{field}");
        }
        let mut reader = Read::with(vec![Ok(vec![member(), member()])]);
        assert!(super::read(&mut reader, &context, 128).await.is_err());
        assert_eq!(reader.queries.len(), 1);
    });
}
#[test]
fn disabled_or_unobserved_layout_is_unavailable_without_querying_native_tables() {
    crate::reads::testing::complete(async {
        let mut rows = context_rows("2026-11-13T10:00:00.123456Z");
        rows[3] = Ok(vec![]);
        let (context, _) = super::context(&mut Read::with(rows)).await.unwrap();
        let mut reader = Read::default();
        let observed = super::read(&mut reader, &context, 128).await.unwrap();
        assert!(observed.rows.is_empty());
        assert!(reader.queries.is_empty());
        assert!(observed.coverage.iter().all(|source| source.state == culprit_model::SourceState::Unavailable));
    });
}
#[test]
fn statistics_select_denial_keeps_native_members_but_transport_timeout_and_unconfirmed_work_are_terminal() {
    crate::reads::testing::complete(async {
        let (context, _) = super::context(&mut Read::with(context_rows("2026-11-13T10:00:00.123456Z"))).await.unwrap();
        let mut reader = Read::with(vec![Ok(vec![member()]), Err(Error::new(ErrorCode::PermissionDenied, "denied"))]);
        let observed = super::read(&mut reader, &context, 128).await.unwrap();
        assert_eq!(observed.rows.len(), 1);
        assert_eq!(observed.coverage[0].state, culprit_model::SourceState::Collected);
        assert_eq!(observed.coverage[1].state, culprit_model::SourceState::Unavailable);
        for error in [CollectionStop::TimedOut.error(), CollectionStop::CancellationUnconfirmed.error()] {
            let mut reader = Read::with(vec![Ok(vec![member()]), Err(error)]);
            assert!(super::read(&mut reader, &context, 128).await.is_err());
            assert_eq!(reader.queries.len(), 2);
        }
    });
}

#[test]
fn bounded_native_table_lookahead_marks_each_retained_prefix_partial_without_a_complete_group_claim() {
    crate::reads::testing::complete(async {
        let (context, _) = super::context(&mut Read::with(context_rows("2026-11-13T10:00:00.123456Z"))).await.unwrap();
        let other = "cccccccc-0000-4000-8000-000000000003";
        let mut reader = Read::with(vec![
            Ok(vec![member(), member().with_fields(&[("member_id", Value::from(other))])]),
            Ok(vec![statistics(), statistics().with_fields(&[("member_id", Value::from(other))])]),
        ]);
        let observed = super::read(&mut reader, &context, 1).await.unwrap();
        assert_eq!(observed.rows.len(), 2);
        assert!(observed.coverage.iter().all(|source| source.state == culprit_model::SourceState::Partial
            && !source.complete_scope
            && source.records == 1));
        assert!(reader.queries.iter().all(|(_, parameters, limit)| *limit == 2 && parameters == &vec![Value::UInt(2)]));
    });
}
