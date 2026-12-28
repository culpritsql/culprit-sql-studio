mod context_tests {
    use culprit_model::{
        error::Error,
        plan::export::{ExportFormat, ExportOptions},
    };
    use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids};

    use super::super::*;

    fn sources<'a>(
        connections: &'a crate::Connections<'a>,
        pair: [Option<&'a PlanComparisonSource>; 2],
    ) -> [Option<SelectedComparisonSource<'a>>; 2] {
        SelectedComparisonSource::select_pair(connections, pair).unwrap()
    }

    #[test]
    fn scoped_comparison_uses_each_plans_owner() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let before = crate::fixture_admission::parse_plan_fixture(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#,
        )
        .unwrap();
        let after = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
        assert_ne!(before.engine, after.engine);
        let before_view = workspace.plan_view(&before).unwrap();
        let after_view = workspace.plan_view(&after).unwrap();
        assert_eq!((before_view.id(), after_view.id()), (before.engine.clone(), after.engine.clone()));
        let expected = crate::fixture_admission::fixture_plan_diff(&before, "Before", &after, "After");
        let scoped = workspace.diff_plans_in(before_view, "Before", after_view, "After", [None; 2]).unwrap();
        assert_eq!(serde_json::to_vec(&expected).unwrap(), serde_json::to_vec(&scoped).unwrap());
        assert!(!scoped.comparable);
        assert!(scoped.cost_ratio.is_none());
        assert!(scoped.headlines[0].contains("different engines"));
    }

    fn comparison_plan() -> Plan {
        crate::fixture_admission::parse_plan_fixture(
            r#"[{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":12.5,"Plan Rows":1,"Actual Rows":2000,"Actual Loops":1,"Actual Total Time":25}}]"#,
        )
        .unwrap()
    }

    #[test]
    fn selected_comparison_context_propagates_owner_and_read_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(roster));
        let report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let connection = &report.snapshot.connection;
        crate::reports::save(&workspace.paths().reports_dir(connection), &report).unwrap();
        let expected: Error = culprit_model::EngineRefusal::UnknownEngine { tag: "mssql".into() }.into();

        let plan = comparison_plan();
        let view = workspace.plan_view(&plan).unwrap();
        let source = PlanComparisonSource {
            target: PlanComparisonTarget::Archive(connection.clone()),
            report_id: report.snapshot.id.clone(),
            query_id: report.snapshot.queries().iter().find(|row| row.plan.is_some()).unwrap().id.clone(),
            plan_id: None,
        };
        let connections = workspace.connections();
        let error = workspace
            .diff_plans_in(
                view,
                "Before",
                view,
                "After",
                sources(&connections, [Some(&source), None]).each_ref().map(Option::as_ref),
            )
            .unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
        let full = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        for workspace in [&workspace, &full] {
            let connections = workspace.connections();
            let absent = PlanComparisonSource { query_id: "missing-query".into(), ..source.clone() };
            let error = workspace
                .diff_plans_in(
                    workspace.plan_view(&plan).unwrap(),
                    "Before",
                    workspace.plan_view(&plan).unwrap(),
                    "After",
                    sources(&connections, [Some(&absent), None]).each_ref().map(Option::as_ref),
                )
                .unwrap_err();
            assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
            assert!(error.message.contains("missing-query"));
            let absent = PlanComparisonSource { plan_id: Some("missing-plan".into()), ..source.clone() };
            let error = workspace
                .diff_plans_in(
                    workspace.plan_view(&plan).unwrap(),
                    "Before",
                    workspace.plan_view(&plan).unwrap(),
                    "After",
                    sources(&connections, [Some(&absent), None]).each_ref().map(Option::as_ref),
                )
                .unwrap_err();
            assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
            assert!(error.message.contains("missing-plan"));
        }
        let missing = PlanComparisonSource { report_id: "missing".into(), ..source };
        let error = workspace
            .diff_plans_in(
                view,
                "Before",
                view,
                "After",
                sources(&connections, [Some(&missing), None]).each_ref().map(Option::as_ref),
            )
            .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
    }

    #[test]
    fn comparison_statistics_are_attached_only_to_the_selected_side() {
        culprit_model::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
            report.snapshot.statistics = vec![culprit_model::catalog::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_status_idx".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let before = comparison_plan();
            let query = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
            query.plan = Some(before.clone());
            let source = PlanComparisonSource {
                target: PlanComparisonTarget::Archive(report.snapshot.connection.clone()),
                report_id: report.snapshot.id.clone(),
                query_id: query.id.clone(),
                plan_id: None,
            };
            crate::reports::save(&workspace.paths().reports_dir(source.target.name()), &report).unwrap();

            let mut unrelated = before.clone();
            unrelated
                .edit_portable(|plan_fields| {
                    plan_fields.total_cost += 1.0;
                    Ok(())
                })
                .unwrap();
            let bad_before = workspace.plan_view(&unrelated).unwrap();
            let valid = workspace.plan_view(&before).unwrap();
            let connections = workspace.connections();
            assert!(
                workspace
                    .diff_plans_in(
                        bad_before,
                        "Before",
                        valid,
                        "After",
                        sources(&connections, [Some(&source), None]).each_ref().map(Option::as_ref),
                    )
                    .is_err()
            );
            let snapshot =
                workspace.reports().comparison_snapshot(source.target.name(), &source.report_id, None, None).unwrap();
            let acquired = required_comparison_plan(&snapshot, &source).unwrap();
            // The report writer omits the derived plan view. Every retained field is still present.
            let mut retained = before.clone();
            retained
                .edit_portable(|plan_fields| {
                    plan_fields.view = None;
                    Ok(())
                })
                .unwrap();
            assert_eq!(serde_json::to_value(acquired).unwrap(), serde_json::to_value(&retained).unwrap());

            for second_owner in [engine_ids::POSTGRES, engine_ids::MSSQL] {
                let after = crate::fixture_admission::plan_with_owner(&before, second_owner);
                let diff = workspace
                    .diff_plans_in(
                        workspace.plan_view(&before).unwrap(),
                        "Before",
                        workspace.plan_view(&after).unwrap(),
                        "After",
                        sources(&connections, [Some(&source), None]).each_ref().map(Option::as_ref),
                    )
                    .unwrap();
                let mut estimates = diff.scenarios.iter().filter(|s| s.kind == culprit_plans::ScenarioKind::Estimates);
                let before = estimates.find(|s| s.a.is_some()).unwrap();
                let after = diff
                    .scenarios
                    .iter()
                    .find(|s| s.kind == culprit_plans::ScenarioKind::Estimates && s.b.is_some())
                    .unwrap();
                let stale = "Statistics on orders are stale: 50% of the table changed since they were updated.";
                assert_eq!(before.detail.as_deref(), Some(stale));
                assert!(!after.detail.as_deref().unwrap().contains("Statistics on"), "{after:?}");
            }
        });
    }

    #[test]
    fn comparison_keeps_an_exact_report_after_alias_replacement() {
        culprit_model::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut first: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
            let a = comparison_plan();
            let b = a.clone();
            first.snapshot.statistics = vec![culprit_model::catalog::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let write = |mut report: culprit_core::Report, plan| {
                let row = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
                row.plan = Some(plan);
                let source = PlanComparisonSource {
                    target: PlanComparisonTarget::Archive(report.snapshot.connection.clone()),
                    report_id: report.snapshot.id.clone(),
                    query_id: row.id.clone(),
                    plan_id: None,
                };
                crate::reports::save(&workspace.paths().reports_dir(source.target.name()), &report).unwrap();
                source
            };
            let mut second = first.clone();
            let source_a = write(first, a.clone());
            second.snapshot.server.database = "another_database".into();
            second.snapshot.identity.as_mut().unwrap().database.clone_from(&second.snapshot.server.database);
            second.snapshot.id = "20261122T123000.000Z".into();
            second.snapshot.taken_at = "2026-11-22T12:30:00Z".into();
            second.snapshot.statistics[0].modifications = Some(250.0);
            let source_b = write(second, b.clone());
            let [a_view, b_view] = [workspace.plan_view(&a).unwrap(), workspace.plan_view(&b).unwrap()];
            let connections = workspace.connections();
            for ([a, b], [left, right], expected) in [
                ([a_view, b_view], [&source_a, &source_b], [50, 25]),
                ([b_view, a_view], [&source_b, &source_a], [25, 50]),
            ] {
                let difference = workspace
                    .diff_plans_in(
                        a,
                        "Before",
                        b,
                        "After",
                        sources(&connections, [Some(left), Some(right)]).each_ref().map(Option::as_ref),
                    )
                    .unwrap();
                for (left, percentage) in [true, false].into_iter().zip(expected) {
                    let scenario = difference
                        .scenarios
                        .iter()
                        .find(|scenario| {
                            scenario.kind == culprit_plans::ScenarioKind::Estimates
                                && if left { scenario.a.is_some() } else { scenario.b.is_some() }
                        })
                        .unwrap();
                    assert_eq!(scenario.detail.as_deref(), Some(
                        format!("Statistics on orders are stale: {percentage}% of the table changed since they were updated.").as_str()
                    ));
                }
            }

            let snapshot = workspace
                .reports()
                .comparison_snapshot(source_a.target.name(), &source_a.report_id, None, None)
                .unwrap();
            let checked = crate::resolve_snapshot(&snapshot, workspace.roster()).unwrap();
            let plan = comparison_row(&snapshot, &source_a).unwrap().plan.as_ref().unwrap();
            let recorded = workspace.plan_view(plan).unwrap();
            let catalog = culprit_core::analysis::plan_catalog::compare_catalog_in(recorded, checked).unwrap();
            let expected: Error = culprit_model::EngineRefusal::InvalidSource.into();
            let refusal = crate::plan_io::compare(
                (recorded.wire(), "Before"),
                (b_view.wire(), "After"),
                CompareCatalogs::new(Some(catalog.clone()), Some(catalog)),
                workspace.roster(),
            )
            .unwrap_err();
            assert_eq!(refusal.message, expected.message);
        });
    }

    #[test]
    fn replacing_a_report_cannot_share_catalogs_across_acquired_revisions() {
        culprit_model::i18n::scope("en", || {
            let directory = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
            let before = comparison_plan();
            let mut after = before.clone();
            after
                .edit_portable(|plan_fields| {
                    plan_fields.root.est_rows = 2000.0;
                    Ok(())
                })
                .unwrap();
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            rows[0].plan = Some(before);
            rows[1].plan = Some(after);
            let ids = [rows[0].id.clone(), rows[1].id.clone()];
            let connection = report.snapshot.connection.clone();
            workspace
                .connections()
                .add(crate::NewConnection {
                    name: connection.clone(),
                    input: "postgres://reader@reports.invalid/demo".into(),
                    auth: Some(culprit_model::AuthKind::NONE),
                    ..Default::default()
                })
                .unwrap();
            let route = workspace.connections().saved_route(&connection).unwrap();
            let saved = workspace.paths().reports_dir(&route.stored.id);
            report.snapshot.statistics = vec![culprit_model::catalog::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                rows: Some(1000.0),
                modifications: Some(500.0),
                rows_sampled: None,
                last_updated: None,
                auto_created: false,
            }];
            crate::reports::save(&saved, &report).unwrap();
            let acquire = |query: &str| {
                let source = PlanComparisonSource {
                    target: PlanComparisonTarget::Displayed {
                        name: connection.clone(),
                        preference_scope: route.stored.preference_scope(),
                    },
                    report_id: report.snapshot.id.clone(),
                    query_id: query.into(),
                    plan_id: None,
                };
                let snapshot = workspace
                    .reports()
                    .comparison_snapshot(&connection, &source.report_id, Some(&route), None)
                    .unwrap();
                SelectedPlanComparison {
                    route: route.clone(),
                    operand: SelectedOperand::Report { source, snapshot: Box::new(snapshot) },
                }
            };
            let first = acquire(&ids[0]);
            let original_second = acquire(&ids[1]);
            // Replace the exact report without changing its id, database identity or clock.
            report.snapshot.statistics[0].modifications = Some(250.0);
            crate::reports::save(&saved, &report).unwrap();
            let replaced_second = acquire(&ids[1]);
            let compare = |second: &SelectedPlanComparison| {
                workspace
                    .diff_comparison_operands(
                        [ComparisonOperand::Selected(&first), ComparisonOperand::Selected(second)],
                        ["Before", "After"],
                    )
                    .unwrap()
            };
            let detail = |diff: PlanDiff| {
                diff.scenarios
                    .into_iter()
                    .find(|s| s.kind == culprit_plans::ScenarioKind::Estimates && s.a.is_some() && s.b.is_some())
                    .unwrap()
                    .detail
                    .unwrap()
            };
            assert_eq!(
                detail(compare(&original_second)),
                "Statistics on orders are stale: 50% of the table changed since they were updated. The two plans may have been compiled before and after an update."
            );
            assert_eq!(
                detail(compare(&replaced_second)),
                "Different row estimates lead the optimizer to different joins and access paths. They come from different parameter values, newer statistics or a different estimator."
            );
        });
    }

    #[test]
    fn both_plan_operands_require_their_displayed_endpoint_even_when_the_alias_and_report_match() {
        let directory = tempfile::tempdir().unwrap();
        let workspace =
            Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let current = workspace
            .connections()
            .add(crate::NewConnection {
                name: "saved".into(),
                input: "postgres://reader@reports.invalid/demo".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let source = |target: serde_json::Value| {
            serde_json::from_value::<PlanComparisonSource>(serde_json::json!({
                "target": target, "reportId": "same", "queryId": "same", "planId": null
            }))
        };
        let displayed = |scope: &str| source(serde_json::json!({"name": "saved", "preference_scope": scope})).unwrap();
        assert!(source(serde_json::json!({"name": "saved"})).is_err());
        assert!(source(serde_json::json!("saved")).is_err());
        let current = displayed(&current.preference_scope);
        let earlier = displayed("earlier");
        let connections = workspace.connections();
        for pair in [[Some(&current), Some(&earlier)], [Some(&earlier), Some(&current)]] {
            let error = SelectedComparisonSource::select_pair(&connections, pair).err().unwrap();
            let expected = culprit_model::error_detail::CollectionStop::SourceChanged.error();
            assert_eq!(error.detail, expected.detail);
        }
    }

    #[test]
    fn comparisons_refuse_a_foreign_report_or_a_replaced_saved_route() {
        let directory = tempfile::tempdir().unwrap();
        let workspace =
            Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "saved".into(),
                input: "postgres://reader@reports.invalid/demo".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connections().saved_route("saved").unwrap();
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let mut foreign: culprit_core::Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        // The valid report written below must advance the saved route's latest pointer.
        foreign.snapshot.taken_at = "2026-10-10T12:00:00Z".into();
        foreign.snapshot.id = "20261010T120000.000Z".into();
        let plan = comparison_plan();
        let save = |report: &mut culprit_core::Report, stored_id| {
            report.snapshot.connection = "saved".into();
            crate::reports::save(&workspace.paths().reports_dir(stored_id), report).unwrap();
        };
        save(&mut foreign, &route.stored.id);
        let error = workspace.reports().latest_comparison_report(&route).err().unwrap();
        let expected: Error = culprit_model::EngineRefusal::InvalidSource.into();
        assert_eq!(error.message, expected.message);

        save(&mut report, &route.stored.id);
        let mut replacement = route.stored.clone();
        replacement.id = crate::store::new_connection_id().unwrap();
        report.snapshot.server.database = "replacement".into();
        save(&mut report, &replacement.id);
        let writer = crate::store::Store::new(workspace.paths());
        crate::reporting::comparison_read_test::replace_once(move || writer.put("saved", replacement).unwrap());
        let selected = workspace.reports().latest_comparison_report(&route).unwrap().unwrap();
        assert_eq!(selected.snapshot.id, report.snapshot.id);
        assert_ne!(selected.snapshot.server.database, "replacement");
        let operand = SelectedPlanComparison { route, operand: SelectedOperand::Provider(Box::new(plan.clone())) };
        let pair = [ComparisonOperand::Selected(&operand), ComparisonOperand::Submitted(&plan)];
        let error = workspace.diff_comparison_operands(pair, ["Before", "After"]).unwrap_err();
        assert_eq!(error.message, culprit_protocol::SessionActionTarget::changed().message);
    }

    #[test]
    fn redacted_comparison_keeps_both_parent_documents_without_catalog_wording() {
        culprit_model::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
            report.snapshot.statistics = vec![culprit_model::catalog::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let a = comparison_plan();
            let b = crate::fixture_admission::parse_plan_fixture(
                r#"{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":13,"Plan Rows":2000,"Actual Rows":2000,"Actual Loops":1,"Actual Total Time":26}}"#,
            ).unwrap();
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            rows[0].plan = Some(a.clone());
            rows[1].plan = Some(b.clone());
            let [first_id, second_id] = [rows[0].id.clone(), rows[1].id.clone()];
            let source = |query_id| PlanComparisonSource {
                target: PlanComparisonTarget::Archive(report.snapshot.connection.clone()),
                report_id: report.snapshot.id.clone(),
                query_id,
                plan_id: None,
            };
            let first = source(first_id);
            let second = source(second_id);
            crate::reports::save(&workspace.paths().reports_dir(first.target.name()), &report).unwrap();

            let connections = workspace.connections();
            let [a_view, b_view] = [workspace.plan_view(&a).unwrap(), workspace.plan_view(&b).unwrap()];
            let scoped = workspace
                .diff_plans_in(
                    a_view,
                    "Before",
                    b_view,
                    "After",
                    sources(&connections, [Some(&first), Some(&second)]).each_ref().map(Option::as_ref),
                )
                .unwrap();
            assert!(scoped.scenarios.iter().any(|scenario| {
                scenario.detail.as_deref().is_some_and(|s| s.contains("Statistics on orders are stale"))
            }));

            workspace
                .with_comparison_catalogs(
                    [&a, &b],
                    sources(&connections, [Some(&first), Some(&second)]).each_ref().map(Option::as_ref),
                    true,
                    |[a, b], catalogs| {
                        for (format, parent_digest) in [
                            (
                                ExportFormat::Markdown,
                                "f20c5c2f583c02ba575d288d809e985f1265cab8bd608dbb3f2fd758a78b4ba0",
                            ),
                            (ExportFormat::Html, "540d795e14fb325dbff8e77ce7751cc8d8a2e6deb2e20df3f3f634f01bfdde60"),
                        ] {
                            let safe = ExportOptions::default();
                            let expected = culprit_plans::export::export_diff_in(
                                (a.wire(), "Before"),
                                (b.wire(), "After"),
                                CompareCatalogs::default(),
                                format,
                                &safe,
                                "2026-10-01T00:00:00Z",
                                plan_io::scope(workspace.roster()),
                            )?;
                            let actual = culprit_plans::export::export_diff_in(
                                (a.wire(), "Before"),
                                (b.wire(), "After"),
                                catalogs.clone(),
                                format,
                                &safe,
                                "2026-10-01T00:00:00Z",
                                plan_io::scope(workspace.roster()),
                            )?;
                            assert!(!expected.contents.contains("Statistics on orders are stale"));
                            assert_eq!(actual.contents.as_bytes(), expected.contents.as_bytes(), "{format:?}");
                            assert_eq!(culprit_model::plan::digest(actual.contents.as_bytes()), parent_digest);
                        }
                        Ok(())
                    },
                )
                .unwrap();
            let raw = ExportOptions::for_local_reader();
            for format in [ExportFormat::Markdown, ExportFormat::Html] {
                let unredacted = workspace
                    .export_diff_in(
                        (a_view, "Before"),
                        (b_view, "After"),
                        sources(&connections, [Some(&first), Some(&second)]).each_ref().map(Option::as_ref),
                        format,
                        &raw,
                    )
                    .unwrap();
                assert!(unredacted.contents.contains("Statistics on orders are stale"));
            }
        });
    }

    #[test]
    fn redacted_native_comparison_keeps_the_submitted_plan_without_original_text() {
        culprit_model::i18n::scope("en", || {
            let directory = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
            let native = [
                include_str!("../../tests/insights/mssql-grant.sqlplan"),
                include_str!("../../tests/insights/mssql-parallel.sqlplan"),
            ]
            .map(|xml| crate::fixture_admission::parse_plan_fixture(xml).unwrap());
            let [before, after] = native.clone().map(|mut plan| {
                plan.edit_portable(|plan_fields| {
                    plan_fields.raw = None;
                    Ok(())
                })
                .unwrap();
                plan
            });
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            let ids = [rows[0].id.clone(), rows[1].id.clone()];
            for (row, plan) in rows.iter_mut().zip(native) {
                assert!(plan.raw.is_some());
                row.plan = Some(plan);
            }
            let [left, right] = ids.map(|query_id| PlanComparisonSource {
                target: PlanComparisonTarget::Archive(report.snapshot.connection.clone()),
                report_id: report.snapshot.id.clone(),
                query_id,
                plan_id: None,
            });
            crate::reports::save(&workspace.paths().reports_dir(left.target.name()), &report).unwrap();
            let connections = workspace.connections();
            workspace
                .with_comparison_catalogs(
                    [&before, &after],
                    sources(&connections, [Some(&left), Some(&right)]).each_ref().map(Option::as_ref),
                    true,
                    |[a, b], catalogs| {
                    assert!(a.wire().raw.is_none() && b.wire().raw.is_none());
                    let filter =
                        "SELECT TOP ? o.id, o.total, o.created_at FROM shop.orders o WHERE o.customer_id < ? ORDER BY";
                    for (format, before) in [
                        (ExportFormat::Markdown, filter),
                        (ExportFormat::Html, "[culprit_demo].[shop].[orders].[customer_id]"),
                    ] {
                        let file = culprit_plans::export::export_diff_in(
                            (a.wire(), "Before"),
                            (b.wire(), "After"),
                            catalogs.clone(),
                            format,
                            &ExportOptions::default(),
                            "2026-10-01T00:00:00Z",
                            plan_io::scope(workspace.roster()),
                        )?;
                        let said = file.contents.replace('\\', "").replace("&lt;", "<");
                        for kept in [
                            "took 5.3× longer because it uses",
                            "Index Scan (ix_orders_customer_id) on orders",
                            before,
                            "GROUP BY o.customer_id ORDER BY items DESC OPTION (MAXDOP 4)",
                            "Only in B: Clustered Index Scan on order_items",
                        ] {
                            assert!(said.contains(kept), "{format:?} without {kept:?}");
                        }
                        for original in ["TOP 100", "< 2000", "(2000)"] {
                            assert!(!said.contains(original), "{format:?} with {original:?}");
                        }
                    }
                    Ok(())
                })
                .unwrap();
        });
    }

    #[test]
    fn comparisons_read_prepared_statistics_without_replaying_retained_evidence() {
        let dir = std::env::temp_dir().join(format!("culprit-compare-context-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let workspace = Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        assert!(!report.snapshot.statistics.is_empty(), "the comparison must retain actual prepared statistics");
        report.evidence = Some(culprit_core::ReportEvidence {
            input: Box::new(report.snapshot.clone()),
            collected: None,
            recorded_changes: vec![],
        });
        let saved = workspace.paths().reports_dir(&report.snapshot.connection);
        crate::reports::save(&saved, &report).unwrap();
        let path = saved.join(format!("{}.json", report.snapshot.id));
        assert!(crate::reports::load(&path).is_ok());
        assert!(crate::reports::load_analysis_input(&path).is_ok());
        let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let version = value["_culprit_store"]["version"].clone();
        assert!(version.is_number(), "the current writer supplies the encoding version");
        value["_culprit_store"]["input"]["changes"].as_array_mut().unwrap().push(serde_json::json!({
            "kind": "set", "path": ["statistics"], "value": "not-a-statistics-array"
        }));
        assert_eq!(value["_culprit_store"]["version"], version);
        assert_eq!(value["snapshot"]["statistics"], serde_json::to_value(&report.snapshot.statistics).unwrap());
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(crate::reports::load(&path).is_err());
        assert!(crate::reports::load_analysis_input(&path).is_err());
        assert!(workspace.reports().latest(&report.snapshot.connection, Default::default()).is_err());
        let snapshot = workspace
            .reports()
            .comparison_snapshot(&report.snapshot.connection, &report.snapshot.id, None, None)
            .unwrap();
        assert_eq!(snapshot.taken_at, report.snapshot.taken_at);
        assert_eq!(
            serde_json::to_value(snapshot.statistics).unwrap(),
            serde_json::to_value(&report.snapshot.statistics).unwrap()
        );
        assert!(workspace.reports().comparison_snapshot(&report.snapshot.connection, "missing", None, None).is_err());
        std::fs::write(&path, "not a report").unwrap();
        assert!(
            workspace
                .reports()
                .comparison_snapshot(&report.snapshot.connection, &report.snapshot.id, None, None)
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

mod finding_export_tests {
    use culprit_model::plan::export::{ExportFormat, ExportOptions};

    use super::super::*;

    #[test]
    fn finding_file_names_are_built_from_fixed_check_identity() {
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../../fixtures/mariadb-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let title = r#"Observed SELECT "sample-marker" / café \ log"#;
        report.findings[0].title = title.into();
        let check_stem = culprit_plans::export::file_stem(&report.findings[0].check);
        let safe = ExportOptions::default();
        let raw = ExportOptions::for_local_reader();
        for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
            let builtin = finding_export(&report, &roster, 0, format, &safe).unwrap();
            assert_eq!(builtin.name, format!("{check_stem}.{ext}"));
        }
        // A plug-in can claim the check field of an actual built-in result.
        report.findings[0].id = culprit_model::FindingId::parse("external-check:orders").unwrap();
        for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
            let unredacted = finding_export(&report, &roster, 0, format, &raw).unwrap();
            assert_eq!(unredacted.name, format!("observed-select-sample-marker-caf-log.{ext}"));
            for title in [title, "'sample-marker'", "…"] {
                report.findings[0].title = title.into();
                assert_eq!(finding_export(&report, &roster, 0, format, &safe).unwrap().name, format!("finding.{ext}"));
            }
            report.findings[0].title = title.into();
        }
    }
}
