use super::*;
use culprit_core::telemetry::DatabaseIdentityExt;
use culprit_model::{EngineRefusal, Roster, error::Error, t};
use culprit_model::{identity::NativeIdentity, snapshot_options::SnapshotOptions};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use std::path::{Path, PathBuf};

fn fixture_scope(snapshot: &Snapshot) -> (culprit_model::ResolvedEngine, &'static Roster) {
    let roster = crate::fixture_admission::fixture_roster();
    (roster.require(&snapshot.server.engine).unwrap(), roster)
}

fn detached_digest_input(path: &Path) -> analysis::Input {
    let mut input = reports::load_analysis_input(path).unwrap();
    let (owner, roster) = fixture_scope(&input.snapshot);
    reports::rebase_on_scans_in(path.parent().unwrap(), &mut input.snapshot, roster, owner).unwrap();
    // A file has no authority to supply stamps to a keyless test service.
    input.detach_redaction_tokens();
    input
}

fn fixture_source(input: analysis::Input) -> Report {
    let (owner, roster) = fixture_scope(&input.snapshot);
    analysis::digest_source(input, &[], roster, owner).unwrap()
}

fn fixture_digest(
    report: &Report,
    previous: Option<&Report>,
    top: usize,
    top_queries: usize,
) -> culprit_model::reports::digest::Digest {
    let (_, roster) = fixture_scope(&report.snapshot);
    let source = resolve_report(report, roster).unwrap();
    let view = digest_view(&source).unwrap();
    let prior = previous.map(|p| digest_view(&resolve_report(p, roster).unwrap()).unwrap());
    let digest = view.digest(prior.as_ref(), top, top_queries).unwrap();
    with_details_in(&source, &view, digest, previous).unwrap()
}

fn save(paths: &Paths, at: &str, population: Option<NativeIdentity>) -> (PathBuf, Report) {
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json");
    let mut report: Report = serde_json::from_str(&std::fs::read_to_string(fixture).unwrap()).unwrap();
    report.snapshot.id = at.replace(['-', ':'], "");
    report.snapshot.taken_at = at.into();
    report.snapshot.options =
        Some(SnapshotOptions { workload_population: population.clone(), ..SnapshotOptions::default() });
    report.snapshot.workload.as_mut().unwrap().population = population;
    let ingress =
        crate::redaction_ingress::RedactionIngress::from_test_secret(&culprit_model::Secret::new("7".repeat(64)))
            .unwrap();
    crate::redaction_ingress::stamp_snapshot_with(&mut report.snapshot, &ingress);
    let directory = paths.reports_dir("shop");
    reports::save(&directory, &report).unwrap();
    (directory.join(format!("{}.json", report.snapshot.id)), report)
}

fn report_reader<'a>(
    paths: &'a Paths,
    store: &'a crate::store::Store,
    roster: &'a Arc<Roster>,
    secrets: Option<&'a Arc<dyn crate::secrets::SecretStore>>,
) -> Reports<'a> {
    Reports { blocking: Default::default(), paths, store, roster, checks: &[], secrets }
}

fn paths(home: &Path) -> Paths {
    Paths { config: home.join("config"), data: home.join("data") }
}

fn digest_secrets(paths: &Paths) -> Arc<dyn crate::secrets::SecretStore> {
    let store = Arc::new(crate::secrets::Memory::default());
    RedactionIngress::initialize_new(paths, store.as_ref()).unwrap();
    store
}

#[test]
fn default_digest_keeps_its_anchor_and_baseline_across_interleaved_selected_scans() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let secrets = digest_secrets(&paths);
    save(&paths, "2026-11-01T10:00:00Z", None);
    save(&paths, "2026-11-01T11:00:00Z", Some(NativeIdentity::new("7")));
    save(&paths, "2026-11-01T12:00:00Z", None);
    save(&paths, "2026-11-01T13:00:00Z", Some(NativeIdentity::new("18")));
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, Some(&secrets));
    let latest = service.latest("shop", Default::default()).unwrap().unwrap();
    let digest = service
        .digest(crate::DigestOptions { name: Some("shop"), report: None, since: None, top: 5, top_queries: 5 })
        .unwrap();
    assert_eq!(latest.snapshot.taken_at, "2026-11-01T12:00:00Z");
    assert_eq!(digest.taken_at, latest.snapshot.taken_at);
    assert_eq!(digest.since.unwrap().taken_at, "2026-11-01T10:00:00Z");
    assert!(digest.measurement.unwrap().population.is_none());
}

#[test]
fn selected_reports_need_an_explicit_file_when_no_default_digest_exists() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let secrets = digest_secrets(&paths);
    let (path, mut report) = save(&paths, "2026-11-01T11:00:00Z", Some(NativeIdentity::new("7")));
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, Some(&secrets));
    assert!(service.latest("shop", Default::default()).unwrap().is_none());
    let error = service
        .digest(crate::DigestOptions { name: Some("shop"), report: None, since: None, top: 5, top_queries: 5 })
        .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
    let explicit = service
        .digest(crate::DigestOptions { name: Some("shop"), report: Some(&path), since: None, top: 5, top_queries: 5 })
        .unwrap();
    assert_eq!(explicit.taken_at, report.snapshot.taken_at);
    // The test file carries a deliberately unrelated key. Derive the expected selector from this
    // workspace and directory, independently of any identity metadata supplied by the file.
    let ingress =
        RedactionIngress::for_detached_digest(&paths.config, secrets.as_ref(), path.parent().unwrap()).unwrap();
    crate::redaction_ingress::detach_snapshot(&mut report.snapshot);
    crate::redaction_ingress::stamp_snapshot_with(&mut report.snapshot, &ingress);
    let checked = culprit_core::ResolvedSnapshot::resolve(&report.snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&checked).unwrap();
    let selected = explicit.measurement.unwrap().population;
    assert_eq!(selected, shared.workload.unwrap().population);
    assert!(culprit_model::RedactionToken::parse(&selected.unwrap().id).is_ok());
    assert!(explicit.since.is_none());
}

#[test]
fn malformed_current_digest_input_wins_over_a_missing_baseline() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, None);
    let malformed = home.path().join("bad.json");
    let missing = home.path().join("missing.json");
    std::fs::write(&malformed, "{").unwrap();

    let expected = reports::load_analysis_input(&malformed).err().unwrap();
    let actual = service
        .digest(crate::DigestOptions {
            name: None,
            report: Some(&malformed),
            since: Some(&missing),
            top: 5,
            top_queries: 5,
        })
        .unwrap_err();
    assert_eq!((actual.code, actual.message, actual.hint), (expected.code, expected.message, expected.hint));
}

#[test]
fn explicit_baseline_decode_wins_over_the_excluded_digest_owner() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (path, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
    let service = report_reader(&paths, &store, &roster, None);
    let missing = home.path().join("missing.json");
    let malformed = home.path().join("bad.json");
    std::fs::write(&malformed, "{").unwrap();

    for since in [&missing, &malformed] {
        let expected = read_digest(since).unwrap_err();
        let actual = service
            .digest(crate::DigestOptions {
                name: None,
                report: Some(&path),
                since: Some(since),
                top: 5,
                top_queries: 5,
            })
            .unwrap_err();
        assert_eq!((actual.code, actual.message, actual.hint), (expected.code, expected.message, expected.hint));
    }
}

#[test]
fn public_digest_replays_only_scoped_selectors_and_never_renders_imported_fields() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let secrets = digest_secrets(&paths);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, Some(&secrets));
    let scan = home.path().join("scan.json");
    std::fs::write(&scan, include_bytes!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let prior = home.path().join("previous-digest.json");
    let current = service
        .digest_json(crate::DigestOptions { name: None, report: Some(&scan), since: None, top: 100, top_queries: 5 })
        .unwrap();
    let compare = |baseline: &serde_json::Value| {
        std::fs::write(&prior, serde_json::to_vec(baseline).unwrap()).unwrap();
        service.digest_json(crate::DigestOptions {
            name: None,
            report: Some(&scan),
            since: Some(&prior),
            top: 100,
            top_queries: 5,
        })
    };
    let wire = serde_json::to_value(
        service
            .digest(crate::DigestOptions { name: None, report: Some(&scan), since: None, top: 100, top_queries: 5 })
            .unwrap(),
    )
    .unwrap();
    assert!(wire["top"].as_array().unwrap().iter().any(|row| row["detail"]["fix"]["sql"].is_object()));
    assert!(current["top"].as_array().unwrap().iter().any(|row| row["detail"]["fix"]["sql"].is_string()));
    // A counter source cannot compare an observation to itself. Replay both forms of the
    // earlier digest against the next measurement from the same database and reset epoch.
    assert!(compare(&current).unwrap()["since"].is_null());
    let mut next = reports::load_analysis_input_in(&scan, Some(&roster)).unwrap().snapshot;
    let observed = chrono::DateTime::parse_from_rfc3339(&next.taken_at).unwrap() + chrono::TimeDelta::seconds(1);
    next.id = observed.format("%Y%m%dT%H%M%SZ").to_string();
    next.taken_at = observed.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    std::fs::write(&scan, serde_json::to_vec(&next).unwrap()).unwrap();
    let expected = service
        .digest_json(crate::DigestOptions { name: None, report: Some(&scan), since: None, top: 100, top_queries: 5 })
        .unwrap();
    for prior in [&current, &wire] {
        let replay = compare(prior).unwrap();
        assert_eq!(replay["since"]["taken_at"], current["taken_at"]);
        assert_eq!(replay["top"], expected["top"]);
        assert_eq!(replay["index_advice"], expected["index_advice"]);
        for group in ["new", "fixed", "worse", "again"] {
            assert_eq!(replay["since"][group], serde_json::json!([]), "{group}");
        }
    }
    let mut raw = current.clone();
    let row = raw["findings"].as_array_mut().unwrap().iter_mut().find(|row| row["check"] == "hot-updates").unwrap();
    assert!(row["id"].as_str().unwrap().starts_with("hot-updates:redacted-"));
    row["id"] = "hot-updates:archive.wide".into();
    let refusal = compare(&raw).unwrap_err();
    assert!(!serde_json::to_string(&refusal).unwrap().contains("archive.wide"));

    let marker = "PRIVATE_imported_digest_input";
    let mut hostile = current.clone();
    hostile["connection"] = marker.into();
    hostile["server"] = marker.into();
    hostile["top"][0]["detail"]["fix"] = serde_json::json!({
        "summary": marker, "sql": {"kind":"advice","parts":[{"kind":"product","text":marker}]}
    });
    hostile["index_advice"] = serde_json::json!({"create":[{"sql":marker}]});
    for row in hostile["findings"].as_array_mut().unwrap() {
        row["id"] = format!("{}:{marker}:{}", row["check"].as_str().unwrap(), row["id"].as_str().unwrap()).into();
        row["title"] = marker.into();
        row["impact"] = marker.into();
        row["also"] = serde_json::json!([marker]);
        row["detail"] = serde_json::json!({"summary":marker, "fix":{"sql":marker}});
    }
    let compared = compare(&hostile).unwrap();
    let fixed = compared["since"]["fixed"].as_array().unwrap();
    assert!(!fixed.is_empty(), "a current assessment must support a recovered baseline item");
    assert!(fixed.iter().any(|row| row["title"].as_str().is_some_and(|s| !s.is_empty() && s != "[redacted]")));
    assert!(!compared.to_string().contains(marker));
}

#[test]
fn digest_masks_database_qualifiers_and_keeps_each_index_and_query_link() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let secrets = digest_secrets(&paths);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let path = home.path().join("mysql.json");
    std::fs::write(&path, include_bytes!("../../../../fixtures/mysql-demo.json")).unwrap();
    for key in [None, Some(&secrets)] {
        let service = report_reader(&paths, &store, &roster, key);
        let digest = service
            .digest(crate::DigestOptions { name: None, report: Some(&path), since: None, top: 100, top_queries: 20 })
            .unwrap();
        let ids = digest.findings.iter().map(|row| row.id.as_str()).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), digest.findings.len());
        assert!(digest.top.iter().all(|row| ids.contains(row.id.as_str())));
        let mut links = digest.top_queries.iter().flat_map(|query| &query.findings).peekable();
        assert!(links.peek().is_some());
        assert!(links.all(|id| ids.contains(id.as_str())));
        let advice = digest.index_advice.as_ref().unwrap();
        let row = advice.drop.iter().find(|row| row.kind == "duplicate").expect("duplicate index");
        let target = row.finding.as_deref().unwrap();
        let alias = target.strip_prefix("duplicate-index:").unwrap();
        assert!(ids.contains(target));
        assert!(row.table.ends_with(".orders") || row.table.ends_with(".products"), "{}", row.table);
        if key.is_some() {
            assert!(culprit_model::RedactionToken::parse(alias).is_ok(), "{alias}");
        } else {
            assert!(alias.starts_with(culprit_model::REDACTED_PLACEHOLDER), "{alias}");
        }
        let wire = serde_json::to_string(&digest).unwrap();
        assert!(!wire.contains("shop."));
        assert!(!wire.contains("`shop`."));
    }
}

#[test]
fn digest_comparison_rejects_malformed_evidence_and_unadmitted_owners_without_echoing_input() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (path, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap());
    let service = report_reader(&paths, &store, &roster, None);
    let prior = home.path().join("previous-digest.json");
    let digest = serde_json::to_value(
        service
            .digest(crate::DigestOptions { name: None, report: Some(&path), since: None, top: 100, top_queries: 5 })
            .unwrap(),
    )
    .unwrap();
    assert!(digest["findings"].as_array().unwrap().len() >= 2);
    let marker = "PRIVATE_imported_digest_input";
    for field in ["/taken_at", "/findings/0/id", "/findings/0/severity", "/counts/high", "/identity/engine"] {
        let mut malformed = digest.clone();
        *malformed.pointer_mut(field).unwrap() = marker.into();
        std::fs::write(&prior, serde_json::to_vec(&malformed).unwrap()).unwrap();
        let err = service
            .digest(crate::DigestOptions {
                name: None,
                report: Some(&path),
                since: Some(&prior),
                top: 5,
                top_queries: 5,
            })
            .unwrap_err();
        assert!(!serde_json::to_string(&err).unwrap().contains(marker), "{field}");
    }
    let mut duplicate = digest;
    duplicate["findings"][1]["id"] = duplicate["findings"][0]["id"].clone();
    std::fs::write(&prior, serde_json::to_vec(&duplicate).unwrap()).unwrap();
    assert!(
        service
            .digest(crate::DigestOptions {
                name: None,
                report: Some(&path),
                since: Some(&prior),
                top: 5,
                top_queries: 5
            })
            .is_err()
    );
}

#[test]
fn a_mistyped_digest_does_not_repeat_its_text() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("digest.json");
    let canary = "CANARY_DIGEST_9f3a";
    std::fs::write(
        &path,
        format!(r#"{{"counts":{{"active":"{canary}","high":0,"medium":0,"low":0,"stopped":0}},"findings":[]}}"#),
    )
    .unwrap();
    let error = read_digest(&path).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput, "{error}");
    assert!(!error.message.contains(canary), "{error}");
}

#[test]
fn detached_views_do_not_depend_on_other_admitted_engines() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (path, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let full = culprit_portable_roster::builtin_roster();
    let report = crate::reading::open_in(&path, &full).unwrap();
    let narrow = culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
    let output = |roster| {
        let report = crate::reading::open_in(&path, roster).unwrap();
        let admitted = resolve_report(&report, roster).unwrap();
        serde_json::to_vec(&serde_json::json!({
            "dashboard": crate::dashboard_report_in(&admitted),
            "waits": admitted.snapshot().waits(),
            "drift": crate::drift_reports_in(&report, &report, roster).unwrap(),
            "text": crate::reading::text_in(&admitted).unwrap(),
        }))
        .unwrap()
    };
    assert_eq!(output(&narrow), output(&full));
}

#[test]
fn report_views_and_digest_refuse_an_excluded_owner() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (path, report) = save(&paths, "2026-11-01T10:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
    let service = report_reader(&paths, &store, &roster, None);
    for error in [
        resolve_report(&report, &roster).err().unwrap(),
        service.index_advice_for_report(report.clone()).unwrap_err(),
        crate::reading::open_in(&path, &roster).unwrap_err(),
        service
            .digest(crate::DigestOptions { name: None, report: Some(&path), since: None, top: 5, top_queries: 5 })
            .unwrap_err(),
        crate::drift_reports_in(&report, &report, &roster).unwrap_err(),
    ] {
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }
}

#[test]
fn postgres_demo_keeps_its_locked_checks_with_scoped_applicability() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pg-demo.report.json");
    let saved: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    assert!(resolve_report(&saved, &roster).is_ok());
    let saved_check = saved.locked.iter().find(|locked| locked.check.id == "repeated-request").unwrap();
    assert_eq!(saved_check.check.engines.len(), 5);
    let reopened = crate::reading::open_in(&path, &roster).unwrap();
    let projected = reopened.locked.iter().find(|locked| locked.check.id == "repeated-request").unwrap();
    assert_eq!(projected.check.engines, [engine_ids::POSTGRES]);
}

#[test]
fn report_admission_checks_a_nested_plans_own_engine() {
    let home = tempfile::tempdir().unwrap();
    let (_, mut report) = save(&paths(home.path()), "2026-11-01T10:00:00Z", None);
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
    let error = resolve_report(&report, &roster).err().unwrap();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("postgres"));
}

mod projection;

#[test]
fn digest_preserves_single_report_redacted_output() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (path, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, None);
    let input = detached_digest_input(&path);
    let expected_report = fixture_source(input);
    let expected = fixture_digest(&expected_report, None, 5, 5);
    let scoped = service
        .digest(crate::DigestOptions { name: None, report: Some(&path), since: None, top: 5, top_queries: 5 })
        .unwrap();
    assert_eq!(serde_json::to_string(&scoped).unwrap(), serde_json::to_string(&expected).unwrap());
}

#[test]
fn digest_preserves_plan_owner_priority_after_structural_preflight() {
    use culprit_core::{
        Observation, ObservationBody,
        facts::{EngineFact, PostgresFact},
    };
    use culprit_model::lookup_observer::observe_policy;
    use culprit_postgres_knowledge::maintenance::FreezeAge;

    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let path = home.path().join("snapshot.json");
    let store = crate::store::Store::new(&paths);
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let mysql: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let plan = mysql.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
    let sqlite = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let full = Arc::new(culprit_portable_roster::builtin_roster());
    let digest = |roster| {
        report_reader(&paths, &store, roster, None).digest(crate::DigestOptions {
            name: None,
            report: Some(&path),
            since: None,
            top: 5,
            top_queries: 5,
        })
    };
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let error = digest(&sqlite).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("mysql"));
    assert_eq!(digest(&full).unwrap().taken_at, snapshot.taken_at);

    // An attached plan can have a separate owner. An embedded observation cannot.
    snapshot.observations.push(Observation::database(
        "multixacts",
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(FreezeAge {
            subject: snapshot.server.database.clone(),
            age: 1000.0,
            freeze_max_age: Some(400_000_000.0),
        }))),
    ));
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let error = digest(&full).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    snapshot.observations.pop();

    snapshot.identity = Some(snapshot.database_identity());
    snapshot.identity.as_mut().unwrap().engine = engine_ids::MYSQL;
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    for roster in [&sqlite, &full] {
        let (error, lookups, native, profiles) = observe_policy(|| digest(roster).unwrap_err());
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, "The telemetry source returned missing, invalid or unsupported fields.");
        assert_eq!(error.hint, None);
        assert_eq!((lookups, native, profiles), (0, 0, 0));
    }
}

#[test]
fn digest_with_a_prior_report_or_digest_preserves_details_and_plan_wording() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (prior_path, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let (path, _) = save(&paths, "2026-11-01T11:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, None);
    let prior = fixture_source(detached_digest_input(&prior_path));
    let top = 100;
    let top_queries = 5;

    let mut input = detached_digest_input(&path);
    input.snapshot.escalations_before = prior
        .snapshot
        .report_comparison(&input.snapshot)
        .allows_comparison()
        .then(|| input.snapshot.index_baselines_from(&prior.snapshot).escalations)
        .flatten();
    if input.snapshot.evictions_before.is_none() {
        input.snapshot.evictions_before =
            culprit_core::analysis::history::eviction_comparison(&prior.snapshot, &input.snapshot);
    }
    let report = fixture_source(input);
    let expected = fixture_digest(&report, Some(&prior), top, top_queries);
    let actual = service
        .digest(crate::DigestOptions { name: None, report: Some(&path), since: Some(&prior_path), top, top_queries })
        .unwrap();
    assert_eq!(serde_json::to_vec(&actual).unwrap(), serde_json::to_vec(&expected).unwrap());
    assert!(
        actual
            .top
            .iter()
            .filter_map(|item| item.detail.as_ref())
            .flat_map(|detail| &detail.queries)
            .any(|query| query.plan.is_some())
    );

    let prior_digest_path = home.path().join("previous-digest.json");
    let prior_digest = fixture_digest(&prior, None, top, top_queries);
    std::fs::write(&prior_digest_path, serde_json::to_vec(&prior_digest).unwrap()).unwrap();
    let mut input = detached_digest_input(&path);
    input.snapshot.escalations_before = None;
    let report = fixture_source(input);
    let (_, roster) = fixture_scope(&report.snapshot);
    let source = resolve_report(&report, roster).unwrap();
    let view = digest_view(&source).unwrap();
    let expected = view.since(&prior_digest, top, top_queries).unwrap();
    let expected = with_details_in(&source, &view, expected, None).unwrap();
    let actual = service
        .digest(crate::DigestOptions {
            name: None,
            report: Some(&path),
            since: Some(&prior_digest_path),
            top,
            top_queries,
        })
        .unwrap();
    assert_eq!(serde_json::to_vec(&actual).unwrap(), serde_json::to_vec(&expected).unwrap());
}

#[test]
fn report_selection_never_returns_unadmitted_provenance_after_selecting() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let service = report_reader(&paths, &store, &roster, None);
    let mut report: Report =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    report.provenance.as_mut().unwrap().baselines.push(culprit_model::identity::BaselineReference {
        purpose: culprit_model::identity::BaselinePurpose::IndexAge,
        scan: culprit_model::identity::ScanReference {
            id: Some("previous".into()),
            taken_at: "2026-10-14T21:01:15Z".into(),
            database: Some(culprit_model::identity::DatabaseIdentity::server(
                engine_ids::MYSQL,
                "shop",
                "fixture.invalid",
                3306,
                None,
            )),
        },
        measurement: None,
        redaction_stamps: None,
    });
    let directory = paths.reports_dir("shop");
    reports::save(&directory, &report).unwrap();
    let path = directory.join(format!("{}.json", report.snapshot.id));
    let selected = std::cell::Cell::new(false);
    let error = service
        .select_from_file(&path, |selection| {
            assert!(selection.finding_index("missing").is_none());
            selected.set(true);
            Ok(())
        })
        .unwrap_err();
    assert!(selected.get());
    assert_eq!(error.message, t!("collection.invalid_source"));
    assert!(error.hint.is_none());
}

#[test]
fn report_selection_binds_collected_copy_after_the_selection_succeeds() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, None);
    let mut report: Report =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let collected: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let query = report.snapshot.queries()[0].id.clone();
    report.evidence = Some(culprit_core::ReportEvidence {
        input: Box::new(report.snapshot.clone()),
        collected: Some(Box::new(collected)),
        recorded_changes: Vec::new(),
    });
    let directory = paths.reports_dir("shop");
    reports::save(&directory, &report).unwrap();
    let path = directory.join(format!("{}.json", report.snapshot.id));
    let missing = Error::not_found("Missing fixture query");
    let actual = service.select_from_file(&path, |_| Err::<(), _>(missing.clone())).unwrap_err();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(missing).unwrap());

    let Err(actual) = service.select_from_file(&path, |selection| {
        assert_eq!(selection.contains_query(&query), Some(true));
        Ok(())
    }) else {
        panic!("a successful selection must not return a foreign collected copy");
    };
    assert_eq!(actual.message, t!("collection.invalid_source"));
    assert!(actual.hint.is_none());
}

#[test]
fn reopen_binds_collected_evidence_to_the_decoded_acquisition_before_resolving_the_engine() {
    use culprit_model::identity::DatabaseIdentity;

    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let engine = roster.require(&engine_ids::SQLITE).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let service = report_reader(&paths, &store, &roster, None);
    let collected: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let query = collected.queries()[0].id.clone();
    let mut report = culprit_core::analysis::analyze_admitted(collected.clone(), &[], &roster, engine).unwrap();
    let mut other_database = collected.clone();
    other_database.identity =
        Some(DatabaseIdentity::file(engine_ids::SQLITE, &collected.server.database, "/data/other.db".into()));
    let mut other_scan = collected.clone();
    other_scan.id = "different-scan".into();
    let mut other_clock = collected.clone();
    other_clock.taken_at = "2026-10-14T21:01:15Z".into();
    let mut other_population = collected.clone();
    other_population.options.get_or_insert_with(Default::default).workload_population =
        Some(NativeIdentity::new("other-population"));
    let mut other_observed_population = collected.clone();
    other_observed_population.workload.as_mut().unwrap().population =
        Some(NativeIdentity::new("other-observed-population"));
    let foreign: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let expected = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
    let directory = paths.reports_dir("shop");
    let path = directory.join(format!("{}.json", report.snapshot.id));
    for copy in [other_database, other_scan, other_clock, other_population, other_observed_population, foreign] {
        report.evidence.as_mut().unwrap().collected = Some(Box::new(copy));
        reports::save(&directory, &report).unwrap();
        for roster in [roster.as_ref(), &excluded] {
            let error = crate::reading::open_in(&path, roster).unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected);
        }
        let missing = Error::not_found("Missing fixture query");
        let error = service.select_from_file(&path, |_| Err::<(), _>(missing.clone())).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(missing).unwrap());
        let error = service
            .select_from_file(&path, |selection| {
                assert_eq!(selection.contains_query(&query), Some(true));
                Ok(())
            })
            .unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }

    report.evidence.as_mut().unwrap().collected = Some(Box::new(collected));
    reports::save(&directory, &report).unwrap();
    let excluded_owner = excluded.require(&engine_ids::SQLITE).err().unwrap();
    let error = crate::reading::open_in(&path, &excluded).unwrap_err();
    assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(excluded_owner).unwrap());
}

fn timescale_replay_event() -> (Snapshot, culprit_core::ChangeEvent) {
    use crate::capture_fixtures::job_executions::JobExecutionCase;
    use crate::capture_fixtures::job_executions::job_execution_evidence;
    use culprit_core::{facts::EngineFact, telemetry::TelemetryRecord};

    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let (source, rows) = job_execution_evidence(JobExecutionCase::TimescaleFailed);
    let rows = rows
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("job fixture") };
            row
        })
        .collect();
    let read = EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let database = source.target.database().unwrap().clone();
    snapshot.server.database.clone_from(&database.database);
    snapshot.bind_identity(database);
    snapshot.taken_at.clone_from(&read.jobs_context().unwrap().observed_from);
    snapshot.set_jobs_fact(Some(read)).unwrap();
    let mut event = culprit_core::analysis::jobs::execution_events_snapshot(&snapshot).unwrap().remove(0);
    event.clear_rendered_text();
    (snapshot, event)
}

#[test]
fn timeline_replay_requires_one_untampered_scheduler_envelope() {
    use culprit_core::analysis::jobs::{execution_events_snapshot, recorded_executions_match};
    let (snapshot, event) = timescale_replay_event();
    let position = snapshot
        .observations
        .iter()
        .position(|row| row.body.engine_fact().is_some_and(|fact| fact.is_jobs_fact()))
        .unwrap();
    let rejects = |scan: &Snapshot| {
        assert!(execution_events_snapshot(scan).is_err());
        assert!(!recorded_executions_match(scan, &[&event]).unwrap());
    };
    let mut duplicated = snapshot.clone();
    duplicated.observations.push(snapshot.observations[position].clone());
    rejects(&duplicated);
    let mut misplaced = snapshot.clone();
    misplaced.observations[position].scope = culprit_model::MeasurementScope::Server;
    rejects(&misplaced);
    let mut renamed = snapshot.clone();
    renamed.observations[position].source = "different-capture".to_owned().into();
    rejects(&renamed);
    let mut keyed = snapshot;
    keyed.observations[position].key = event.id.clone();
    rejects(&keyed);
}

#[test]
fn an_exact_job_reference_cannot_authorize_an_unrelated_timeline_claim() {
    use culprit_core::analysis::jobs::recorded_executions_match;

    let (snapshot, event) = timescale_replay_event();
    assert!(recorded_executions_match(&snapshot, &[&event]).unwrap());
    for field in ["table", "object", "after"] {
        let mut changed = event.clone();
        match field {
            "table" => changed.table = Some(culprit_model::events::EventTable::new("public", "unrelated_table")),
            "object" => changed.object = Some("unrelated_object".into()),
            "after" => changed.after = Some(snapshot.taken_at.clone()),
            _ => unreachable!(),
        }
        assert!(!changed.job_execution_is_valid());
        assert!(!recorded_executions_match(&snapshot, &[&changed]).unwrap(), "{field}");
    }
}

#[test]
fn replay_binds_recorded_job_receipts_to_the_selected_acquisition() {
    use culprit_core::JobExecutionIdentity;
    use culprit_model::JobExecutionStatus;

    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let narrow = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let (snapshot, event) = timescale_replay_event();
    let database = snapshot.database_identity();
    let query = snapshot.queries()[0].id.clone();
    let mut report = crate::fixture_admission::analyze_fixture(snapshot.clone());
    report.evidence.as_mut().unwrap().collected = Some(Box::new(snapshot.clone()));
    let directory = paths.reports_dir("shop");
    let path = directory.join(format!("{}.json", report.snapshot.id));
    let other_target = culprit_model::identity::DatabaseIdentity {
        incarnation: None,
        database: "another-database".into(),
        ..database
    };
    let expected_error = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
    let above_nanoseconds = format!("{}1Z", event.at.strip_suffix('Z').unwrap());
    // Chrono alone truncates the extra digit to the genuine instant.
    assert_eq!(
        chrono::DateTime::parse_from_rfc3339(&above_nanoseconds).unwrap(),
        chrono::DateTime::parse_from_rfc3339(&event.at).unwrap(),
    );
    for (field, value) in [
        ("target", other_target.telemetry_id().unwrap()),
        ("namespace", "8".repeat(64)),
        ("clock", "2000-01-01T00:00:00Z".into()),
        ("native", "93471".into()),
        ("status", String::new()),
        ("at", "2000-01-01T00:00:00Z".into()),
        ("precision", above_nanoseconds),
    ] {
        let mut wrong = event.clone();
        let job = wrong.job_execution.as_mut().unwrap();
        let reference = &mut job.reference;
        match field {
            "target" => reference.acquisition.target_id = value,
            "namespace" => reference.acquisition.namespace = value,
            "clock" => reference.acquisition.observed_from = value,
            "native" => {
                let JobExecutionIdentity::TimescaleHistory(
                    culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleHistoryIdentity { run_id, .. },
                ) = &mut reference.native
                else {
                    panic!("expected Timescale history");
                };
                *run_id = value;
            }
            "status" => job.status = JobExecutionStatus::Succeeded,
            "at" | "precision" => wrong.at = value,
            _ => unreachable!(),
        }
        assert!(reference.verified().is_ok());
        assert_ne!(wrong, event, "{field}");
        report.evidence.as_mut().unwrap().recorded_changes = vec![wrong];
        reports::save(&directory, &report).unwrap();
        for roster in [&roster, &narrow] {
            let error = crate::reading::open_in(&path, roster).unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected_error, "{field}");
            let service = report_reader(&paths, &store, roster, None);
            let error = service
                .select_from_file(&path, |selection| {
                    assert_eq!(selection.contains_query(&query), Some(true));
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected_error, "{field}");
        }
    }

    let offset = chrono::FixedOffset::east_opt(3600).unwrap();
    let equivalent = |clock: &str| culprit_model::parse_utc_instant(clock).unwrap().with_timezone(&offset).to_rfc3339();
    let evidence = report.evidence.as_mut().unwrap();
    evidence.collected.as_mut().unwrap().taken_at = equivalent(&snapshot.taken_at);
    let mut event = event;
    let acquisition = &mut event.job_execution.as_mut().unwrap().reference.acquisition;
    acquisition.observed_from = equivalent(&acquisition.observed_from);
    acquisition.observed_until = equivalent(&acquisition.observed_until);
    event.at = equivalent(&event.at);
    event.until = event.until.as_deref().map(equivalent);
    evidence.recorded_changes = vec![event.clone()];

    let collector = culprit_model::ComponentVersion::package("fixture-collector", "1", None);
    let collection = |completed_at| culprit_model::analysis_provenance::CollectionProvenance {
        collector: collector.clone(),
        started_at: equivalent(&snapshot.taken_at),
        completed_at,
    };

    for completed_at in [Some("not-a-clock".into()), Some("2000-01-01T00:00:00Z".into())] {
        report.provenance.as_mut().unwrap().collection = Some(collection(completed_at));
        reports::save(&directory, &report).unwrap();
        for roster in [&roster, &narrow] {
            let error = crate::reading::open_in(&path, roster).unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected_error);
        }
    }

    report.provenance.as_mut().unwrap().collection = Some(collection(None));
    reports::save(&directory, &report).unwrap();
    let saved = crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap();
    let reopened = crate::reading::open_in(&path, &roster).unwrap();
    let same_bytes = serde_json::to_vec(&reopened).unwrap() == serde_json::to_vec(&saved).unwrap();
    assert!(same_bytes, "the scoped full roster must preserve the saved report bytes");
    for reopened in [reopened, crate::reading::open_in(&path, &narrow).unwrap()] {
        let section = reopened.sections.jobs().expect("retained replay publishes the admitted Timescale read");
        assert_eq!(Some(section), report.sections.jobs());
        assert_eq!(section.rows.len(), 2);
        let key = &event.job_execution.as_ref().unwrap().reference.observation_key;
        let run = section.rows.iter().find(|row| row.observation_key == *key).unwrap();
        assert_eq!(
            culprit_model::parse_utc_instant(run.occurred_at.as_ref().unwrap().as_str()).unwrap(),
            culprit_model::parse_utc_instant(&event.at).unwrap(),
        );
        assert_eq!(reopened.evidence.as_ref().unwrap().recorded_changes, [event.clone()]);
        assert!(reopened.provenance.unwrap().collection.unwrap().completed_at.is_none());
    }
}

#[test]
fn replay_refuses_a_native_job_event_with_its_receipt_stripped() {
    use culprit_core::ChangeEvent;
    use culprit_model::events::{EventKind, EventSource};

    let (snapshot, mut event) = timescale_replay_event();
    let mark = ChangeEvent::new(EventKind::Mark, EventSource::Mark, "orders", &event.at, "Fixture mark");
    let mut report = crate::fixture_admission::analyze_fixture(snapshot);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{}.json", report.snapshot.id));
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    report.evidence.as_mut().unwrap().recorded_changes = vec![mark.clone(), event.clone()];
    reports::save(dir.path(), &report).unwrap();
    let valid = crate::reading::open_in(&path, &roster).unwrap().evidence.unwrap().recorded_changes;
    assert_eq!(valid, [mark.clone(), event.clone()]);
    assert!(valid[0].job_execution.is_none());

    assert!(event.job_execution.take().is_some());
    report.evidence.as_mut().unwrap().recorded_changes = vec![mark, event];
    reports::save(dir.path(), &report).unwrap();
    let expected = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
    let scoped = crate::reading::open_in(&path, &roster).unwrap_err();
    let saved = crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap_err();
    assert_eq!(serde_json::to_value(scoped).unwrap(), expected);
    assert_eq!(serde_json::to_value(saved).unwrap(), expected);
}

#[test]
fn replay_requires_an_index_age_database_basis_even_after_the_original_file_is_pruned() {
    use culprit_model::identity::{BaselinePurpose, ScanReference};

    let home = tempfile::tempdir().unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let mut previous = snapshot.clone();
    previous.id = "20261014T210115.000Z".into();
    previous.taken_at = "2026-10-14T21:01:15Z".into();
    let previous_report = crate::fixture_admission::analyze_fixture(previous.clone());
    reports::save(home.path(), &previous_report).unwrap();
    let previous_file = home.path().join(format!("{}.json", previous.id));
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&engine_ids::SQLITE).unwrap();
    let baselines = culprit_core::analysis::history::date_new_indexes(
        &reports::SavedHistory::new(home.path(), &roster),
        &mut snapshot,
        &[],
        engine,
    )
    .unwrap();
    let baseline = baselines
        .iter()
        .find(|reference| {
            reference.purpose == BaselinePurpose::IndexAge && reference.scan == ScanReference::from(&previous)
        })
        .unwrap()
        .clone();
    let mut report = crate::fixture_admission::analyze_fixture(snapshot);
    report.provenance.as_mut().unwrap().baselines.push(baseline.clone());
    reports::save(home.path(), &report).unwrap();
    let path = home.path().join(format!("{}.json", report.snapshot.id));
    let original = crate::reading::open_in(&path, &roster).unwrap();
    assert!(original.provenance.unwrap().baselines.contains(&baseline));
    std::fs::remove_file(previous_file).unwrap();
    let pruned = crate::reading::open_in(&path, &roster).unwrap();
    assert!(pruned.provenance.unwrap().baselines.contains(&baseline));

    report.provenance.as_mut().unwrap().baselines.last_mut().unwrap().scan.database = None;
    reports::save(home.path(), &report).unwrap();
    let error = crate::reading::open_in(&path, &roster).unwrap_err();
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap()
    );
}

#[test]
fn replay_keeps_authentic_collection_history_and_changes_byte_for_byte() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let engine = roster.require(&engine_ids::SQLITE).unwrap();
    use culprit_core::ChangeEvent;
    use culprit_model::{
        events::{EventKind, EventSource},
        identity::{BaselinePurpose, BaselineReference, ScanReference},
    };

    let home = tempfile::tempdir().unwrap();
    let directory = home.path();
    let collected: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let mut report = culprit_core::analysis::analyze_admitted(collected.clone(), &[], &roster, engine).unwrap();
    let provenance = report.provenance.as_mut().unwrap();
    provenance.collection = Some(culprit_model::analysis_provenance::CollectionProvenance {
        collector: culprit_model::ComponentVersion::package("fixture-collector", "1", None),
        started_at: collected.taken_at.clone(),
        completed_at: None,
    });
    let at = "2026-10-14T21:01:15Z";
    let baseline = BaselineReference {
        purpose: BaselinePurpose::IndexAge,
        scan: ScanReference { id: Some("previous".into()), taken_at: at.into(), database: collected.identity.clone() },
        measurement: None,
        redaction_stamps: None,
    };
    let mut superseded = baseline.clone();
    superseded.purpose = BaselinePurpose::WorkloadTrend;
    superseded.scan.database =
        Some(culprit_model::identity::DatabaseIdentity::server(engine_ids::MYSQL, "shop", "fixture.test", 3306, None));
    provenance.baselines.extend([baseline.clone(), superseded.clone()]);
    let change = ChangeEvent::new(EventKind::Table, EventSource::Database, "orders", at, "Fixture table changed");
    let evidence = report.evidence.as_mut().unwrap();
    evidence.recorded_changes.push(change.clone());
    evidence.collected = Some(Box::new(collected));
    reports::save(directory, &report).unwrap();
    let path = directory.join(format!("{}.json", report.snapshot.id));
    let narrow = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let expected =
        serde_json::to_vec(&crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap())
            .unwrap();
    let replayed = crate::reading::open_in(&path, &narrow).unwrap();
    assert_eq!(serde_json::to_vec(&replayed).unwrap(), expected);
    let evidence = replayed.evidence.unwrap();
    assert!(evidence.collected.is_some());
    assert_eq!(evidence.recorded_changes, [change]);
    let provenance = replayed.provenance.unwrap();
    assert!(provenance.collection.is_some());
    assert!(provenance.baselines.contains(&baseline));
    assert!(!provenance.baselines.contains(&superseded));
}

fn add_mismatched_native_observation(snapshot: &mut Snapshot) {
    use crate::capture_fixtures::readable_secondary_recovery::ReadableSecondaryCase;
    use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_evidence;
    use culprit_core::{
        ObservationBody,
        facts::{EngineFact, PostgresFact},
        telemetry::TelemetryRecord,
    };

    let (_, mut records) = readable_secondary_evidence(ReadableSecondaryCase::PostgresRelation);
    let TelemetryRecord::Operational(mut observation) = records.remove(0) else { panic!("native sample") };
    let ObservationBody::Engine(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecovery(point))) =
        &mut observation.body
    else {
        panic!("PostgreSQL recovery point")
    };
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    let census: culprit_core::telemetry::ActivityCensusRead =
        serde_json::from_value(fixtures["mars"]["read"].clone()).unwrap();
    point.focus.original.session_context = census.observations[0].session_context.clone();
    snapshot.observations.push(observation);
    assert_eq!(
        culprit_model::OwnerVisitor::walk(snapshot, &mut |_| true),
        Err(culprit_model::OwnerWalkError::InvalidContext),
    );
}

#[test]
fn reopen_checks_the_decoded_snapshot_before_rebasing_its_history() {
    use reports::REPLAY_REBASES;

    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("input.json");
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let write = |snapshot: &Snapshot| std::fs::write(&path, serde_json::to_vec(snapshot).unwrap()).unwrap();

    write(&snapshot);
    REPLAY_REBASES.with(|count| count.set(0));
    crate::reading::open_in(&path, &roster).unwrap();
    assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 1);

    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap(),
    );
    let slot = &mut snapshot.workload.as_mut().unwrap().queries[0].plan;
    *slot = Some(crate::fixture_admission::plan_with_owner(slot.as_ref().unwrap(), engine_ids::MYSQL));
    write(&snapshot);
    REPLAY_REBASES.with(|count| count.set(0));
    let refused = crate::reading::open_in(&path, &roster).unwrap_err();
    assert_eq!(refused.hint.as_deref(), Some("mysql"));
    assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 0);

    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut wrong_identity = snapshot.clone();
    wrong_identity.identity.as_mut().unwrap().database = "another-database".into();
    let structural = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
    write(&wrong_identity);
    assert_eq!(
        serde_json::to_value(crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap_err())
            .unwrap(),
        structural
    );
    assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 0);

    add_mismatched_native_observation(&mut snapshot);
    write(&snapshot);
    let full = culprit_portable_roster::builtin_roster();
    let saved = crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap_err();
    let scoped = crate::reading::open_in(&path, &full).unwrap_err();
    assert_eq!(serde_json::to_value(saved).unwrap(), structural);
    assert_eq!(serde_json::to_value(scoped).unwrap(), structural);
    assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 0);
}

#[test]
fn replay_refuses_malformed_identity_before_roster_exclusion_and_rebase() {
    use reports::REPLAY_REBASES;
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let path = home.path().join("input.json");
    let good: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut malformed = good.clone();
    malformed.identity.as_mut().unwrap().database = "another-database".into();
    let full = Arc::new(culprit_portable_roster::builtin_roster());
    let excluding = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    for (input, roster, expected) in [
        (&malformed, &full, Error::from(EngineRefusal::InvalidSource)),
        (&malformed, &excluding, Error::from(EngineRefusal::InvalidSource)),
        (&good, &excluding, excluding.require(&engine_ids::POSTGRES).unwrap_err()),
    ] {
        std::fs::write(&path, serde_json::to_vec(input).unwrap()).unwrap();
        REPLAY_REBASES.with(|count| count.set(0));
        let expected = serde_json::to_vec(&expected).unwrap();
        let reply = crate::reading::open_in(&path, roster).unwrap_err();
        assert_eq!(serde_json::to_vec(&reply).unwrap(), expected);
        let service = report_reader(&paths, &store, roster, None);
        let reply = service.select_from_file::<()>(&path, |_| panic!("selection must not run")).unwrap_err();
        assert_eq!(serde_json::to_vec(&reply).unwrap(), expected);
        assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 0);
    }
}

#[test]
fn reopen_checks_the_collected_snapshots_typed_children_before_rebase() {
    use reports::REPLAY_REBASES;

    let home = tempfile::tempdir().unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut report = crate::fixture_admission::analyze_fixture(snapshot.clone());
    let path = home.path().join(format!("{}.json", report.snapshot.id));
    let full = culprit_portable_roster::builtin_roster();
    report.evidence.as_mut().unwrap().collected = Some(Box::new(snapshot.clone()));
    reports::save(home.path(), &report).unwrap();
    assert!(crate::reading::open_in(&path, &full).unwrap().evidence.unwrap().collected.is_some());

    add_mismatched_native_observation(&mut snapshot);
    report.evidence.as_mut().unwrap().collected = Some(Box::new(snapshot));
    reports::save(home.path(), &report).unwrap();
    let expected = serde_json::to_vec(&Error::from(EngineRefusal::InvalidSource)).unwrap();
    REPLAY_REBASES.with(|count| count.set(0));
    let saved = crate::reading::open_in(&path, crate::fixture_admission::fixture_roster()).unwrap_err();
    let scoped = crate::reading::open_in(&path, &full).unwrap_err();
    assert_eq!(serde_json::to_vec(&saved).unwrap(), expected);
    assert_eq!(serde_json::to_vec(&scoped).unwrap(), expected);
    assert_eq!(REPLAY_REBASES.with(std::cell::Cell::get), 0);
}

#[test]
fn duplicate_saved_id_blocks_named_report_readers_and_history() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let (_, report) = save(&paths, "2026-11-01T10:00:00Z", None);
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let service = report_reader(&paths, &store, &roster, None);
    let row = "id = 'shop'\nengine = 'mssql'\nenvironment = 'local'\nhost = 'fixture.invalid'\n";
    let good = format!("[connections.shop]\n{row}");
    let cfg = paths.connections_file();
    std::fs::create_dir_all(&paths.config).unwrap();
    std::fs::write(&cfg, format!("{good}[connections.other]\n{row}")).unwrap();
    let results = [
        service.latest("shop", Default::default()).map(drop),
        service.at("shop", &report.snapshot.id).map(drop),
        service.history("shop").map(drop),
        service.directory("shop").map(drop),
    ];
    assert!(
        results
            .into_iter()
            .all(|result| result.is_err_and(|error| error.code == culprit_model::error::ErrorCode::InvalidInput))
    );
    std::fs::write(&cfg, good).unwrap();
    assert!(service.latest("shop", Default::default()).unwrap().is_some());
    assert!(service.at("shop", &report.snapshot.id).is_ok());
    assert_eq!(service.history("shop").unwrap().len(), 1);
    assert_eq!(service.directory("shop").unwrap(), paths.reports_dir("shop"));
}
