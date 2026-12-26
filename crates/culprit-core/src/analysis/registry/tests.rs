use culprit_check_kit::{Applicability, Contributions, SharedCheck};
use culprit_checks::pipeline::detect;
use culprit_model::check_evidence::{CheckEvidence, CheckStatus};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, LocalizedText};
use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
use std::cell::RefCell;

fn describe(id: &str) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(id).unwrap(),
        title: id.into(),
        category: Category::Queries,
        engines: if id == "elsewhere" { vec![POSTGRES] } else { vec![MSSQL] },
        requires: if id == "locked" { vec![Capability::TableStats] } else { vec![] },
        description: String::new(),
    }
}

#[test]
fn one_ordered_detection_pass_retains_partial_coverage_and_skips_unavailable_checks() {
    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    snapshot.server.capabilities.clear();
    let checked = RefCell::new(Vec::new());
    let executed = RefCell::new(Vec::new());
    let result = detect(
        &["elsewhere", "locked", "unavailable", "partial", "excluded", "complete"],
        &snapshot.server,
        &roster,
        |id| Ok(describe(id)),
        |&id| {
            checked.borrow_mut().push(id);
            match id {
                "unavailable" => CheckEvidence::Unavailable(LocalizedText::engine("not collected")),
                "partial" => CheckEvidence::Queries {
                    assessed: vec!["one".into()],
                    reason: Some(LocalizedText::engine("missing")),
                },
                "excluded" => CheckEvidence::NotApplicable(LocalizedText::engine("different source")),
                _ => CheckEvidence::Available,
            }
        },
        |&id| {
            executed.borrow_mut().push(id);
            Ok(vec![MSSQL].into())
        },
    )
    .unwrap();
    assert_eq!(result.registered_checks, ["elsewhere", "locked", "unavailable", "partial", "excluded", "complete"]);
    assert_eq!(*checked.borrow(), ["unavailable", "partial", "excluded", "complete"]);
    assert_eq!(*executed.borrow(), ["partial", "complete"]);
    assert_eq!(result.findings, [MSSQL, MSSQL]);
    assert_eq!(result.locked.len(), 1);
    assert_eq!(result.locked[0].check.id.as_str(), "locked");
    assert_eq!(result.locked[0].missing, [Capability::TableStats]);
    assert_eq!(
        result.assessments.iter().map(|assessment| (assessment.check.as_str(), assessment.status)).collect::<Vec<_>>(),
        [
            ("locked", CheckStatus::Unavailable),
            ("unavailable", CheckStatus::Unavailable),
            ("partial", CheckStatus::InsufficientEvidence),
            ("excluded", CheckStatus::NotApplicable),
            ("complete", CheckStatus::Assessed)
        ]
    );
    assert_eq!(result.assessments[2].assessed_queries, ["one"]);
}

#[test]
fn a_foreign_finding_stops_detection_before_the_next_check() {
    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    let result = detect(
        &["first", "foreign", "too-late"],
        &snapshot.server,
        &roster,
        |id| Ok(describe(id)),
        |_| CheckEvidence::Available,
        |&id| match id {
            "first" => Ok(vec![MSSQL].into()),
            "foreign" => Ok(vec![POSTGRES].into()),
            _ => panic!("a failed owner check cannot permit a later callback"),
        },
    );
    assert!(result.is_err());
}

culprit_check_kit::check_list! {
    enum ObservedCheck {
        Any = "test-observer",
    }
}

#[test]
fn replay_claims_each_id_once_before_owner_eligibility_and_runs_new_extensions_in_order() {
    use culprit_check_kit::{Check, CheckDecl, Contributions, Scan};
    use std::sync::Mutex;

    struct Observer<'a> {
        declaration: CheckDecl,
        calls: &'a Mutex<Vec<&'static str>>,
        name: &'static str,
    }

    impl Check for Observer<'_> {
        fn declaration(&self) -> &CheckDecl {
            &self.declaration
        }

        fn run(&self, scan: &Scan<'_>) -> culprit_check_kit::Result<culprit_check_kit::Findings> {
            assert_eq!(scan.engine().id(), MSSQL);
            self.calls.lock().unwrap().push(self.name);
            Ok(Default::default())
        }
    }

    let snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let calls = Mutex::new(Vec::new());
    let observe = |id, name| Observer {
        declaration: CheckDecl {
            id,
            ..CheckDecl::new(
                ObservedCheck::Any,
                Category::Queries,
                culprit_check_kit::who::MEASURED_STATEMENT,
                &[culprit_check_kit::evidence::requirements::Requirement::Unknown],
                || culprit_check_kit::CheckText {
                    title: "Observer".into(),
                    description: "Records which check was selected.".into(),
                },
            )
        },
        calls: &calls,
        name,
    };
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let reserved = crate::analysis::all()
        .into_iter()
        .map(|slot| slot.info_in(engines))
        .find(|info| info.engines.contains(&MSSQL))
        .unwrap();
    let collision = observe(reserved.id, "replace built-in");
    let last = observe(CheckId::parse("test-z").unwrap(), "first registration");
    let duplicate = observe(last.declaration.id.clone(), "replace first registration");
    let first = observe(CheckId::parse("test-a").unwrap(), "last registration");
    let mut foreign = observe(CheckId::parse("test-foreign").unwrap(), "foreign");
    foreign.declaration.applicability = Applicability::Where(|owner| owner.id() == POSTGRES);
    let replace_foreign = observe(foreign.declaration.id.clone(), "replace foreign");
    let extensions: [&dyn Check; 6] = [&collision, &last, &duplicate, &foreign, &replace_foreign, &first];
    let actual = crate::analysis::analyze_portable_snapshot(source, Contributions::default(), &extensions).unwrap();
    let expected = crate::analysis::analyze_portable_snapshot(source, Contributions::default(), &[]).unwrap();
    assert_eq!(*calls.lock().unwrap(), ["first registration", "last registration"]);
    assert_eq!(actual, expected);
}

#[test]
fn the_configuration_declaration_cannot_certify_absence_without_settings() {
    use culprit_check_kit::{Contributions, Scan, settings::CONFIGURATION};
    use culprit_model::{Coverage, SnapshotBase, engine_access::EngineAccess};

    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let engine = roster.require(&MSSQL).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    let registration =
        crate::analysis::checks::builtins().find(|check| check.declaration().id == CONFIGURATION.id).unwrap();
    let access = EngineAccess::admitted(engine);
    let silent = registration.evidence_in(&snapshot, access, &Contributions::default());
    assert!(matches!(silent, CheckEvidence::AllBut { .. }), "nothing says that the processors were read: {silent:?}");
    snapshot.sources.push(culprit_model::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::sources::PROCESSOR_TOPOLOGY.name).unwrap(),
        state: culprit_model::SourceState::Collected,
        reason: None,
    });
    let original = snapshot.checked_base().unwrap();
    let contributions = Contributions::default();
    let measured = Scan::open(&original, engine, &contributions, crate::engines::builtin_analysis_policies()).unwrap();
    assert!(matches!(registration.evidence_in(&snapshot, access, &Contributions::default()), CheckEvidence::Available));
    assert!(CONFIGURATION.can_assess_absence(&measured));

    snapshot.settings.clear();
    let mut fields = original.into_fields();
    fields.settings.clear();
    let base = SnapshotBase::assemble(fields, Coverage::default()).unwrap();
    let empty = Scan::open(&base, engine, &contributions, crate::engines::builtin_analysis_policies()).unwrap();
    assert!(matches!(
        registration.evidence_in(&snapshot, access, &Contributions::default()),
        CheckEvidence::Insufficient(_)
    ));
    assert!(!CONFIGURATION.can_assess_absence(&empty));
}

#[test]
fn every_shipped_gate_is_declared_once_and_only_native_observations_need_a_binding() {
    use culprit_check_kit::evidence::requirements::Requirement;
    let snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    for check in crate::analysis::checks::builtins() {
        let declaration = check.declaration();
        assert!(!declaration.requires.is_empty(), "{}", declaration.id);
        let native = declaration.requires.iter().filter(|r| matches!(r, Requirement::Additional(_))).count();
        assert_eq!(native, usize::from(check.observed(&snapshot).is_some()), "{}", declaration.id);
    }
}

fn verify_native_observation(mut snapshot: crate::SnapshotDraft, declaration: &'static culprit_check_kit::CheckDecl) {
    use culprit_check_kit::evidence::requirements::Requirement;
    use culprit_model::{SourceId, SourceOutcome, SourceState, engine_access::EngineAccess};

    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&snapshot.server.engine).unwrap();
    let access = EngineAccess::admitted(engine);
    let check = crate::analysis::checks::builtins().find(|c| std::ptr::eq(c.declaration(), declaration)).unwrap();
    let [Requirement::Additional(sources)] = declaration.requires else { panic!("missing native evidence gate") };
    assert!(declaration.applies(engine, &[]));
    snapshot.sources.retain(|row| !sources.contains(&row.source.as_str()));
    snapshot.sources.extend(sources.iter().map(|name| SourceOutcome {
        source: SourceId::parse(name).unwrap(),
        state: SourceState::Collected,
        reason: None,
    }));
    assert!(
        matches!(check.evidence_in(&snapshot, access, &Contributions::default()), CheckEvidence::Available),
        "{}",
        declaration.id
    );
    assert!(matches!(
        crate::analysis::evidence::assess_in(declaration.requires, &snapshot, access),
        CheckEvidence::Unavailable(_)
    ));
    let mut empty = snapshot.clone();
    empty.observations.clear();
    assert!(
        matches!(check.evidence_in(&empty, access, &Contributions::default()), CheckEvidence::Insufficient(_)),
        "{}",
        declaration.id
    );
    if !sources.is_empty() {
        snapshot.sources.last_mut().unwrap().state = SourceState::Partial;
        empty.sources.last_mut().unwrap().state = SourceState::Partial;
        assert!(matches!(
            check.evidence_in(&snapshot, access, &Contributions::default()),
            CheckEvidence::Insufficient(_)
        ));
        assert!(matches!(check.evidence_in(&empty, access, &Contributions::default()), CheckEvidence::Unavailable(_)));
    }
}

#[test]
fn five_native_gates_distinguish_measured_zero_missing_bindings_and_partial_reads() {
    use crate::analysis::waits::snapshot_with;
    use culprit_mysql_knowledge::galera::ClusterHealth;
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MYSQL, SQLITE};
    use culprit_postgres_knowledge::maintenance::FreezeAge;
    use culprit_sqlite_knowledge::{checks::diagnoses, evidence::SqliteFact, file::SqliteFileHealth};

    verify_native_observation(snapshot_with(CLICKHOUSE), &culprit_clickhouse_knowledge::health::check::DECLARATION);

    let mut cluster = snapshot_with(MYSQL);
    culprit_mysql_knowledge::facts::scan::set_cluster_health(
        &mut cluster,
        Some(ClusterHealth {
            ready: Some(true),
            connected: Some(true),
            primary_component: Some(true),
            flow_control_paused: Some(0.0),
            ..Default::default()
        }),
    )
    .unwrap();
    verify_native_observation(cluster, &culprit_mysql_knowledge::checks::CLUSTER_HEALTH);

    let mut transactions = snapshot_with(POSTGRES);
    crate::analysis::postgres_settings_fixture::set_multixacts(
        &mut transactions,
        vec![FreezeAge { subject: "table public.orders".into(), age: 0.0, freeze_max_age: Some(400_000_000.0) }],
    );
    verify_native_observation(transactions, &culprit_postgres_knowledge::multixact::DECLARATION);

    let mut file = snapshot_with(SQLITE);
    let health = SqliteFileHealth { wal_bytes: Some(0.0), before: None };
    file.set_own_fact(SqliteFact::FileHealth(Box::new(health)).into()).unwrap();
    verify_native_observation(file, &diagnoses::WAL);

    let mut logged = snapshot_with(SQLITE);
    logged.push_log_failure(culprit_model::workload::LoggedFailure {
        query_id: "statement".into(),
        statement: "select 1".into(),
        code: "busy".into(),
        count: 1.0,
        first_at: None,
        last_at: None,
    });
    verify_native_observation(logged, &diagnoses::LOG_ERRORS);
}

#[test]
fn native_declarations_select_only_their_own_roster_and_publish_their_capability_gate() {
    use culprit_portable_roster::engine_ids::MYSQL;
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let registrations = crate::analysis::all();
    for (owner, declaration) in [
        (MSSQL, &*culprit_mssql::heap_table::DECLARATION),
        (MYSQL, &*culprit_mysql_knowledge::checks::ROW_LOCK_WAITS),
        (POSTGRES, &*culprit_postgres_knowledge::dead_rows::DECLARATION),
    ] {
        let registration =
            registrations.iter().find(|candidate| candidate.info_in(engines).id == declaration.id).unwrap();
        let info = registration.info_in(engines);
        assert_eq!(info.category, declaration.category);
        assert_eq!(info.requires, declaration.capabilities);
        assert_eq!(info.engines, std::slice::from_ref(&owner));
        let others = roster.engines().map(|engine| engine.id()).filter(|id| *id != owner).collect::<Vec<_>>();
        let excluded = culprit_portable_roster::builtin_subset(&others).unwrap();
        assert!(registration.info_in(culprit_model::CheckEngines::Admitted(&excluded)).engines.is_empty());
    }
}

#[test]
fn portable_plan_declarations_keep_distinct_engine_support_and_the_shared_capability_gate() {
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, SQLITE};

    let roster = culprit_portable_roster::builtin_subset(&[POSTGRES, SQLITE, CLICKHOUSE]).unwrap();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let registrations = crate::analysis::all();
    for (id, declaration, supports_local_plans) in [
        ("plan-insights", &*culprit_checks::plan_insights::DECLARATION, true),
        ("plan-warnings", &*culprit_checks::plan_warnings::DECLARATION, false),
    ] {
        let registration = registrations.iter().find(|candidate| candidate.info_in(engines).id == id).unwrap();
        let info = registration.info_in(engines);
        assert_eq!(declaration.id, info.id);
        assert_eq!(info.category, Category::Queries);
        assert_eq!(info.requires, [Capability::QueryPlans]);
        assert_eq!(info.requires, declaration.capabilities);
        for owner in roster.engines() {
            let applicable = owner.id() == POSTGRES || (owner.id() == SQLITE && supports_local_plans);
            assert_eq!(info.engines.contains(&owner.id()), applicable, "{id} for {:?}", owner.id());
        }
    }
}

/// Every check in the order it runs, with the engines it runs on.
const ENGINES_OF_EACH_CHECK: &str = "
    missing-index              mssql
    filtered-scan              mssql postgres yugabyte mysql
    unused-index               mssql postgres yugabyte mysql
    duplicate-index            mssql postgres yugabyte mysql sqlite
    unindexed-fk               mssql postgres yugabyte mysql sqlite
    overlapping-index          mssql postgres yugabyte mysql
    over-indexed               mssql postgres mysql
    scan-heavy                 postgres mysql
    tuning-advice              mssql
    query-family               mssql postgres
    logged-errors              sqlite
    repeated-request           mssql postgres yugabyte mysql sqlite
    heavy-query                mssql postgres yugabyte mysql sqlite clickhouse
    internal-retries           yugabyte
    terminated-queries         yugabyte
    chatty-query               mssql postgres yugabyte mysql clickhouse
    plan-warnings              mssql postgres yugabyte mysql
    plan-insights              mssql postgres yugabyte mysql sqlite
    plan-regression            mssql
    regression                 mssql postgres yugabyte mysql
    unstable-query             mssql postgres yugabyte mysql sqlite clickhouse
    parameter-sensitive        mssql postgres yugabyte mysql sqlite clickhouse
    parallel-worker-shortfall  postgres
    temp-spill                 mssql postgres yugabyte mysql sqlite clickhouse
    clickhouse-health          clickhouse
    disk-space                 clickhouse
    part-limit                 clickhouse
    stale-stats                mssql postgres
    heap-table                 mssql
    dead-rows                  postgres
    xid-age                    postgres
    multixact-age              postgres
    config                     mssql postgres mysql sqlite
    public-endpoint            mssql postgres yugabyte mysql
    unencrypted-connections    mssql postgres yugabyte mysql
    password-auth-enabled      mssql postgres mysql
    audit-disabled             mssql postgres mysql
    backup-retention-short     mssql postgres yugabyte mysql
    integrity-check-overdue    mssql postgres mysql
    damaged-pages              mssql
    deadlocks                  mssql postgres mysql
    memory-grant               mssql
    query-spills               mssql
    memory-queue               mssql
    compile-pressure           mssql
    compile-queue              mssql
    compilation-policy         mssql
    sync-stats-refresh         mssql
    worker-pressure            mssql postgres mysql
    held-cleanup               mssql postgres mysql
    network-wait               mssql postgres yugabyte mysql sqlite clickhouse
    tier-limit                 mssql
    checkpoint-pressure        postgres
    row-lock-waits             mysql
    metadata-lock-waits        mysql
    storage-capacity           mssql
    log-reuse-blocked          mssql
    sequence-capacity          mssql postgres mysql
    operational-errors         mssql postgres mysql
    cluster-health             mysql
    sqlite-wal                 sqlite
    failing-query              mssql mysql
    planning-time              mssql postgres
    jit-overhead               postgres
    log-volume                 mssql postgres
    lock-time                  mssql postgres yugabyte mysql sqlite clickhouse
    work-share                 mssql mysql
    contention-share           mssql mysql
    growing-work               mssql mysql
    repeated-wait              mssql
    sampled-share              yugabyte
    big-result                 mssql postgres yugabyte mysql
    hot-rows                   mssql
    lock-escalations           mssql
    last-page-insert           mssql
    untrusted-constraint       mssql postgres yugabyte
    missing-histogram          mysql
    hot-updates                postgres
    table-bloat                postgres
    large-rows                 mssql postgres
    slow-storage               mssql postgres yugabyte mysql sqlite clickhouse
    connection-churn           mssql postgres mysql
    replica-lag                mssql postgres mysql
    last-actual-plans          mssql
";

/// Fails until the table has a row for a new check and says what a new engine runs, so neither goes unanswered.
#[test]
fn every_check_runs_on_the_engines_in_the_table() {
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let row = |info: CheckInfo| {
        let engines: Vec<_> = info.engines.iter().map(|engine| engine.as_str()).collect();
        format!("{:<27}{}", info.id.as_str(), engines.join(" "))
    };
    let runs: Vec<_> = crate::analysis::all().iter().map(|check| row(check.info_in(engines))).collect();
    let table: Vec<_> = ENGINES_OF_EACH_CHECK.trim().lines().map(str::trim).collect();
    let unanswered: Vec<_> = runs.iter().filter(|row| !table.contains(&row.as_str())).collect();
    assert_eq!(unanswered, [""; 0], "checks that don't run on the engines in the table");
    assert_eq!(runs, table);
}

/// Listing a check that runs everywhere anyway would look like a decision of that engine.
#[test]
fn a_policy_lists_only_checks_that_wait_for_it() {
    let waiting: Vec<_> = crate::analysis::checks::builtins()
        .map(|check| check.declaration())
        .filter(|declaration| matches!(declaration.applicability, Applicability::OptIn))
        .collect();
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let listed = crate::engines::builtin_analysis_policies().opt_in_checks(engine);
        let others: Vec<_> =
            listed.iter().filter(|check| !waiting.iter().any(|declared| declared.id == check.name())).collect();
        assert!(others.is_empty(), "{} lists {others:?}", engine.id());
    }
}

#[test]
fn registered_check_wording_tracks_the_active_language_without_changing_eligibility() {
    use culprit_model::{i18n, t};

    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let registrations = crate::analysis::all();
    let render = || registrations.iter().map(|check| check.info_in(engines)).collect::<Vec<_>>();
    let english = i18n::scope("en", render);
    for language in ["de", "fr", "es", "en"] {
        i18n::scope(language, || {
            let translated = render();
            assert_eq!(translated.len(), english.len());
            for (info, original) in translated.iter().zip(&english) {
                assert_eq!(info.id, original.id);
                assert_eq!(info.category, original.category);
                assert_eq!(info.engines, original.engines);
                assert_eq!(info.requires, original.requires);
                assert!(!info.title.is_empty() && !info.description.is_empty(), "{} in {language}", info.id);
            }
            let config = translated.iter().find(|info| info.id == "config").unwrap();
            assert_eq!(config.title, t!("check.config.info.title"));
            assert_eq!(config.description, t!("check.config.info.description"));
            let health = translated.iter().find(|info| info.id == "clickhouse-health").unwrap();
            assert_eq!(health.title, t!("provider.clickhouse.check"));
            assert_eq!(health.description, t!("provider.clickhouse.check_description"));
            if language != "en" {
                assert!(translated.iter().zip(&english).any(|(a, b)| a.title != b.title));
            }
        });
    }
}

#[test]
fn an_engine_that_runs_the_connection_check_says_how_to_judge_connections() {
    let policies = crate::engines::builtin_analysis_policies();
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let policy = policies.get(engine).unwrap();
        assert_eq!(
            policy.opt_in_checks.contains(&SharedCheck::ConnectionChurn),
            policy.connection_churn.is_some(),
            "{}",
            engine.id()
        );
    }
}
