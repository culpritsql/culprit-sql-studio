use super::*;
use crate::group_replication::{
    MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupMember, MysqlGroupStatistics,
};
use crate::replication_reports::group_replication::{MAX_GROUP_REPLICATION_ENTRIES, unavailable};
use culprit_model::{Counter, SourceState, error::ErrorCode, format};

fn statistics() -> MysqlGroupReplicationPoint {
    MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
        group_id: "group-native".into(),
        member_id: "remote-member".into(),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        view_id: Some("view-original".into()),
        certification_queue: Some(Counter::new(0)),
        checked: Some(Counter::new(u64::MAX)),
        conflicts: Some(Counter::new(9_007_199_254_740_993)),
        rows_validating: None,
        applier_queue: Some(Counter::new(3)),
        remote_applied: None,
        local_proposed: Some(Counter::new(17)),
        local_rollback: Some(Counter::new(1)),
    }))
}

fn row(point: MysqlGroupReplicationPoint) -> Row {
    Row {
        source: ObservedSourceId::new(point.source()),
        key: point.key().unwrap(),
        fact: Fact::MysqlGroupReplication(Box::new(point)),
    }
}

/// One member of the group and what the group counted about it.
fn capture() -> Capture {
    let stats = statistics();
    let member = MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
        group_id: stats.group_id().into(),
        member_id: stats.member_id().into(),
        channel: stats.channel().into(),
        observed_at: "2020-01-01T00:00:00.4Z".into(),
        state: "ONLINE".into(),
        role: Some("SECONDARY".into()),
        version: Some("8.4.7".into()),
    }));
    let observer =
        crate::instance::resource(crate::reads::Flavor::Mysql, "aaaaaaaa-0000-4000-8000-000000000001").unwrap();
    Capture {
        context: context(observer),
        source: MYSQL_GROUP_REPLICATION_SOURCE,
        dataset: MysqlCaptureDataset::GroupReplication,
        scope: Fact::GroupReplicationScope {
            metadata: Box::new(MysqlGroupReplicationMetadata {
                observed_at: "2020-01-01T00:00:00Z".into(),
                group_id: Some("group-native".into()),
                plugin_status: Some("ACTIVE".into()),
                members_layout: true,
                statistics_layout: true,
            }),
        },
        sources: vec![
            StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 1),
            StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 1),
        ],
        records: 2,
        rows: vec![row(member), row(stats)],
    }
}

fn change_member(row: &mut Row, change: impl FnOnce(&mut MysqlGroupMember)) {
    let Fact::MysqlGroupReplication(point) = &mut row.fact else { panic!() };
    let MysqlGroupReplicationPoint::Member(member) = point.as_mut() else { panic!() };
    change(member);
    row.key = point.key().unwrap();
}

fn change_statistics(row: &mut Row, change: impl FnOnce(&mut MysqlGroupStatistics)) {
    let Fact::MysqlGroupReplication(point) = &mut row.fact else { panic!() };
    let MysqlGroupReplicationPoint::Statistics(stats) = point.as_mut() else { panic!() };
    change(stats);
    row.key = point.key().unwrap();
}

#[test]
fn a_capture_says_itself_which_read_it_is_and_what_it_recorded() {
    refuses_what_only_a_capture_says::<GroupReplicationReport>(&capture());
}

#[test]
fn observed_member_role_and_exact_queues_totals_are_visible_without_current_database_or_query_cause() {
    let report = capture().report::<GroupReplicationReport>(true).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.native_rows, Some(2));
    assert_eq!(report.observed_rows, 2);
    let entry = &report.entries[0];
    assert_eq!(entry.explanation, t!("view.group_replication.queued"));
    assert_eq!(entry.scope, MeasurementScope::Server);
    assert_eq!(entry.fields.iter().find(|f| f.key == "role").unwrap().value.as_deref(), Some("SECONDARY"));
    assert_eq!(entry.groups[0].fields[0].value.as_deref(), Some("0"));
    assert_eq!(entry.groups[0].fields[1].value.as_deref(), Some("3"));
    assert_eq!(entry.groups[0].fields[2].value, None);
    assert_eq!(
        entry.groups[1].fields[0].value.as_deref(),
        Some(format::digits("18446744073709551615".into()).as_str())
    );
    assert_eq!(entry.groups[1].fields[1].value.as_deref(), Some(format::digits("9007199254740993".into()).as_str()));
    assert_eq!(entry.investigation, t!("view.group_replication.investigate"));
    assert_eq!(entry.verify, t!("view.group_replication.verify"));
    assert!(report.limitations.contains(&t!("view.group_replication.limit.reset")));
    assert_eq!(report.original.unwrap().context.database_writable, None);
}
#[test]
fn native_error_unreachable_and_recovery_states_have_exact_meaning_without_changing_ordinary_zero_context() {
    for (state, key) in [
        ("ERROR", "view.group_replication.member_error"),
        ("UNREACHABLE", "view.group_replication.member_unreachable"),
        ("RECOVERING", "view.group_replication.member_recovering"),
        ("ONLINE", "view.group_replication.member_context"),
        ("unknown-future-state", "view.group_replication.member_context"),
    ] {
        let mut capture = capture();
        change_member(&mut capture.rows[0], |member| member.state = state.into());
        change_statistics(&mut capture.rows[1], |stats| {
            stats.certification_queue = Some(Counter::new(0));
            stats.applier_queue = Some(Counter::new(0));
        });
        let report = capture.report::<GroupReplicationReport>(true).unwrap();
        assert_eq!(report.entries[0].explanation, culprit_model::i18n::t(key, &[]));
        assert_eq!(report.entries[0].groups[0].fields[1].value.as_deref(), Some("0"));
        assert!(report.entries[0].conditions.is_empty());
    }
}
#[test]
fn source_denial_and_missing_body_do_not_lend_other_members_roles_or_create_zero_metrics() {
    for denied in [MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE] {
        let mut capture = capture();
        capture.rows.retain(|row| row.source != denied);
        capture.records = 1;
        let item = capture.sources.iter_mut().find(|source| source.source == denied).unwrap();
        *item = StateSourceCoverage::unavailable(denied.into(), ErrorCode::PermissionDenied, None);
        let report = capture.report::<GroupReplicationReport>(true).unwrap();
        assert_eq!(report.sources.iter().find(|s| s.source == denied).unwrap().state, SourceState::Unavailable);
        let entry = &report.entries[0];
        if denied == MYSQL_GROUP_MEMBERS_SOURCE {
            assert_eq!(entry.title, t!("view.group_replication.statistics_title"));
            assert_eq!(entry.fields.iter().find(|f| f.key == "role").unwrap().value, None);
        } else {
            assert!(entry.groups.iter().flat_map(|g| &g.fields).all(|f| f.value.is_none()));
        }
    }
    let mut cut = capture();
    cut.rows.truncate(1);
    let partial = cut.report::<GroupReplicationReport>(false).unwrap();
    assert_eq!(partial.native_rows, Some(2));
    assert_eq!(partial.observed_rows, 1);
    assert!(
        partial.sources.iter().all(|s| s.state == SourceState::Partial
            && s.reason_text() == Some(t!("view.group_replication.partial").as_str()))
    );
    assert!(cut.report::<GroupReplicationReport>(true).is_err());
}
#[test]
fn distinct_native_member_or_channel_never_borrows_a_counterpart_and_duplicate_or_foreign_rows_refuse() {
    let mut other_member = capture();
    change_statistics(&mut other_member.rows[1], |stats| stats.member_id = "other-member".into());
    let report = other_member.report::<GroupReplicationReport>(true).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert!(report.entries.iter().any(|entry| entry.fields.iter().find(|f| f.key == "role").unwrap().value.is_none()));
    let mut twice = capture();
    twice.rows.push(twice.rows[0].clone());
    assert!(twice.report::<GroupReplicationReport>(false).is_err());
    let mut foreign = capture();
    change_statistics(&mut foreign.rows[1], |stats| stats.group_id = "foreign-group".into());
    assert!(foreign.report::<GroupReplicationReport>(true).is_err());
}
#[test]
fn qualified_empty_and_unavailable_are_historical_context_and_withdrawal_loses_indivisible_native_authority() {
    let mut nobody = capture();
    nobody.rows.clear();
    nobody.records = 0;
    for coverage in &mut nobody.sources {
        *coverage = StateSourceCoverage::observed(coverage.source.clone(), 0, true);
    }
    let empty = nobody.report::<GroupReplicationReport>(true).unwrap();
    assert!(empty.entries.is_empty());
    assert!(empty.sources.iter().all(|s| s.state == SourceState::Empty));
    assert!(empty.limitations.contains(&t!("view.group_replication.limit.coverage")));
    let withdrawn = unavailable(&culprit_model::message!("view.group_replication.invalid"));
    assert!(withdrawn.original.is_none());
    assert_eq!(withdrawn.native_rows, None);
    assert!(withdrawn.entries.is_empty());
    assert!(withdrawn.sources.iter().all(|s| s.state == SourceState::Unavailable));
}
#[test]
fn bounded_member_presentation_preserves_original_native_counts_and_explicit_partiality() {
    let mut many = capture();
    let member = many.rows.swap_remove(0);
    many.rows.clear();
    for n in 0..40 {
        let mut row = member.clone();
        change_member(&mut row, |member| member.member_id = format!("member-{n}"));
        many.rows.push(row);
    }
    many.records = 40;
    many.sources = vec![
        StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 40),
        StateSourceCoverage::observed(MYSQL_GROUP_STATISTICS_SOURCE.into(), 0, true),
    ];
    let result = many.report::<GroupReplicationReport>(true).unwrap();
    assert_eq!(result.entries.len(), MAX_GROUP_REPLICATION_ENTRIES);
    assert_eq!(result.native_rows, Some(40));
    assert_eq!(result.observed_rows, 40);
    assert!(result.entries_limited);
}

#[test]
fn incomplete_read_keeps_terminal_native_source_outcomes() {
    for expected in [SourceState::Unavailable, SourceState::NotApplicable] {
        let mut capture = capture();
        capture.rows.truncate(1);
        capture.records = 1;
        capture.sources[1] = match expected {
            SourceState::Unavailable => StateSourceCoverage::unavailable(
                MYSQL_GROUP_STATISTICS_SOURCE.into(),
                ErrorCode::PermissionDenied,
                None,
            ),
            SourceState::NotApplicable => StateSourceCoverage::not_applicable(MYSQL_GROUP_STATISTICS_SOURCE.into()),
            _ => unreachable!(),
        };

        let report = capture.report::<GroupReplicationReport>(false).unwrap();
        assert_eq!(report.sources[0].state, SourceState::Partial);
        let statistics = &report.sources[1];
        assert_eq!(statistics.state, expected);
        let denied = t!("view.group_replication.unavailable");
        assert_eq!(statistics.reason_text(), (expected == SourceState::Unavailable).then_some(denied.as_str()));
        assert_eq!(report.native_rows, Some(1));
        assert_eq!(report.observed_rows, 1);
        assert!(report.entries[0].groups.iter().flat_map(|group| &group.fields).all(|field| field.value.is_none()));
    }
}

/// What a member can answer about its group. Nothing of it may look like something else to a reader.
fn answers() -> Vec<(&'static str, Capture)> {
    let counted = |change: &dyn Fn(&mut MysqlGroupStatistics)| {
        let mut capture = capture();
        change_statistics(&mut capture.rows[1], change);
        capture
    };
    let denied = |source: &str| {
        let mut capture = capture();
        capture.rows.retain(|row| row.source != source);
        capture.records = 1;
        let coverage = capture.sources.iter_mut().find(|coverage| coverage.source == source).unwrap();
        *coverage = StateSourceCoverage::unavailable(source.into(), ErrorCode::PermissionDenied, None);
        capture
    };
    let mut partial = capture();
    let mut disabled = Capture { rows: vec![], records: 0, ..capture() };
    let Fact::GroupReplicationScope { metadata } = &mut disabled.scope else { panic!() };
    metadata.plugin_status = None;
    metadata.group_id = None;
    for source in [MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE] {
        let of = |coverage: &&mut StateSourceCoverage| coverage.source == source;
        *partial.sources.iter_mut().find(of).unwrap() = StateSourceCoverage::observed(source.into(), 1, false);
        *disabled.sources.iter_mut().find(of).unwrap() =
            StateSourceCoverage::unavailable(source.into(), ErrorCode::Unsupported, None);
    }
    vec![
        ("queued", capture()),
        ("zero", counted(&|stats| stats.applier_queue = Some(Counter::new(0)))),
        ("null", counted(&|stats| stats.certification_queue = None)),
        ("statistics denied", denied(MYSQL_GROUP_STATISTICS_SOURCE)),
        ("members denied", denied(MYSQL_GROUP_MEMBERS_SOURCE)),
        ("partial", partial),
        ("disabled", disabled),
    ]
}

#[test]
fn canonical_member_state_exact_wide_totals_queues_and_next_steps_are_bounded_without_native_proof_payloads() {
    let report = capture().report::<GroupReplicationReport>(true).unwrap();
    let text = text(&report);
    assert!(text.contains(report.title.as_str()));
    assert!(text.contains(report.entries[0].explanation.as_str()));
    assert!(text.contains(&format::digits("9007199254740993".into())));
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(text.contains("2020-01-01T00:00:00Z"));
    assert!(text.chars().count() < 8192);
    withholds_native_names(&text);
}

#[test]
fn independent_denied_partial_native_null_and_zero_remain_distinct_in_every_shown_report() {
    for (case, capture) in answers() {
        let report = capture.report::<GroupReplicationReport>(true).unwrap();
        for outcome in &report.sources {
            if let Some(reason) = &outcome.reason {
                assert!(reason.source().is_some(), "the reason must come from the catalog ({case})");
            }
        }
        let value = shown(&report, redacted());
        assert_eq!(value["sources"], serde_json::to_value(&report.sources).unwrap(), "{case}");
        assert_eq!(value["read_complete"], true, "{case}");
        assert_eq!(value["native_rows"], report.native_rows.unwrap(), "{case}");
        withholds_native_names(&value.to_string());
        let queues = &value["entries"][0]["groups"][0]["fields"];
        let totals = &value["entries"][0]["groups"][1]["fields"];
        match case {
            "queued" => assert_eq!(totals[1]["value"], format::digits("9007199254740993".into())),
            "zero" => assert_eq!(queues[1]["value"], "0"),
            "null" => assert!(queues[0]["value"].is_null()),
            "disabled" => assert!(value["entries"].as_array().unwrap().is_empty()),
            _ => assert_eq!(value["entries"].as_array().unwrap().len(), 1, "{case}"),
        }
    }
}

#[test]
fn shared_output_uses_independent_clocks_and_withholds_member_fields_in_any_position() {
    let mut report = capture().report::<GroupReplicationReport>(true).unwrap();
    let entry = &mut report.entries[0];
    let private = ReplicationField {
        key: "member_id".into(),
        label: "Private member".into(),
        value: Some("private-member-canary".into()),
    };
    entry.fields.push(private.clone());
    entry.groups[0].fields.push(private);
    let value = shown(&report, redacted());
    let fields = value["entries"][0]["fields"].as_array().unwrap();
    let keys = fields.iter().map(|field| field["key"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(keys, ["state", "role", "version", "member_observed_at", "statistics_observed_at"]);
    assert_eq!(fields[3]["value"], "2020-01-01T00:00:00.4Z");
    assert_eq!(fields[4]["value"], "2020-01-01T00:00:00.5Z");
    assert_eq!(value["original_read_bounds"]["until"], "2020-01-01T00:00:01Z");
    let text = text(&report);
    for hidden in ["private-member-canary", "2020-01-01T00:00:00.4Z", "2020-01-01T00:00:00.5Z"] {
        assert!(!text.contains(hidden));
    }
    assert!(text.contains("2020-01-01T00:00:01Z"));
    assert!(!value.to_string().contains("private-member-canary"));
}
