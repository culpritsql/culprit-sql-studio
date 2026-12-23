//! End-to-end workspace keyed redaction contract tests.

use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::provider_observation::ProviderReadKind;
use std::sync::Arc;

use async_trait::async_trait;
use culprit_core::{LiveState, SnapshotDraft as Snapshot};
use culprit_model::resources::SpaceUsage;
use culprit_model::{
    AuthKind, FileKind, ServerInfo,
    error::{Error, ErrorCode, Result},
    identity::{DatabaseIdentity, DatabaseLocation},
    interactive::{ExplainMode, ResultSet},
    resources::{FileIo, FileIoContext, FileScope, Replica, ReplicaRole},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids};
use culprit_workspace::{
    AgentAccess, NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
    secrets::{Memory, SecretStore},
};

struct ReplayProvider(Snapshot);

#[async_trait]
impl ProviderReads for ReplayProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&self.0.server.engine).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(self.0.server.clone())
    }
    async fn acquire(&self, connection: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        let mut s = self.0.clone();
        s.connection = connection.into();
        culprit_core::SnapshotAcquisition::from_snapshot(s)
    }
}

#[async_trait]
impl Provider for ReplayProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("unused"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("unused"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("unused"))
    }
}

fn fixture_snapshot_with_canaries(same_label: &str) -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    s.identity = Some(DatabaseIdentity {
        engine: engine_ids::MSSQL,
        database: s.server.database.clone(),
        location: DatabaseLocation::Server {
            host: "private-db-host.canary.invalid".into(),
            port: 14333,
            instance: Some(same_label.into()),
        },
        incarnation: Some(same_label.into()),
    });
    let pressure = s.pressure.get_or_insert_default();
    pressure.files = vec![FileIo {
        context: FileIoContext::STORAGE,
        name: format!("/private/vol/{same_label}/data.mdf"),
        name_token: None,
        kind: FileKind::Data,
        database: Some(s.server.database.clone()),
        reads: 5_000.0,
        read_ms: Some(250_000.0),
        read_bytes: Some(5_000.0 * 8192.0),
        writes: 0.0,
        write_ms: Some(0.0),
        write_bytes: Some(0.0),
        scope: Some(FileScope::Database),
        stats_reset: None,
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: None,
    }];
    let mut replica = Replica::new(same_label, ReplicaRole::Replica);
    replica.state = Some("SYNCHRONIZED".into());
    replica.error = Some("private-replica-error-canary".into());
    pressure.replicas.push(replica);

    s.push_space(SpaceUsage {
        origin: None,
        name: format!("/private/vol/{same_label}/data.mdf"),
        name_token: None,
        kind: FileKind::Data,
        scope: FileScope::Database,
        total_bytes: 100.0 * 1024.0 * 1024.0 * 1024.0,
        used_bytes: 97.0 * 1024.0 * 1024.0 * 1024.0,
        parts: Vec::new(),
        growth_enabled: Some(false),
        limit_bytes: Some(100.0 * 1024.0 * 1024.0 * 1024.0),
        reuse_wait: None,
    });
    s
}

fn provisioned_workspace(dir: &std::path::Path, store: Arc<Memory>, snapshot: Snapshot, reopen: bool) -> Workspace {
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let ws = if reopen {
        Workspace::open_in(dir, roster).with_secrets(store).unwrap()
    } else {
        Workspace::create_in(dir, roster, store).unwrap()
    };
    let ws = ws
        .with_provider(
            engine_ids::MSSQL,
            ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new(move |_, _| Ok(Box::new(ReplayProvider(snapshot.clone())) as Box<dyn Provider>)),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    if !reopen {
        ws.connections()
            .add(NewConnection {
                name: "shop".into(),
                input: "mssql://reader@private-db-host.canary.invalid:14333/culprit_demo".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    ws
}

#[tokio::test]
async fn a_workspace_keeps_scan_replay_and_agent_tokens_scoped_to_the_saved_connection() {
    use culprit_model::SensitiveKind;

    let home = tempfile::tempdir().unwrap();
    let snapshot = fixture_snapshot_with_canaries("same-label");
    let file = snapshot.pressure.as_ref().unwrap().files[0].name.clone();
    let ws = provisioned_workspace(&home.path().join("workspace"), Arc::new(Memory::default()), snapshot, false);
    ws.connections()
        .add(NewConnection {
            name: "staging".into(),
            input: "mssql://reader@private-db-host.canary.invalid:14333/culprit_demo".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    ws.set_agent_access("staging", AgentAccess::Query).unwrap();

    let prod = ws.agent_read("shop").unwrap();
    assert_eq!(prod.access(), AgentAccess::Stats);
    let staging = ws.agent_read("staging").unwrap();
    let left = prod.identity_masker().unwrap();
    let right = staging.identity_masker().unwrap();
    assert!(left.is_keyed() && right.is_keyed());
    for &kind in SensitiveKind::ALL {
        let differs = left.mask(kind, "same-label") != right.mask(kind, "same-label");
        assert_eq!(differs, kind.hides("same-label"), "{kind:?}");
    }
    let sql = "SELECT * FROM public.orders";
    assert_ne!(prod.audit_sql_fingerprint(sql).unwrap(), staging.audit_sql_fingerprint(sql).unwrap());

    let scan = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let file_token = |snapshot: &Snapshot| {
        snapshot.pressure.as_ref().unwrap().files[0].name_token.as_ref().unwrap().as_str().to_owned()
    };
    let original = left.stamp(SensitiveKind::FilePath, &file).unwrap().to_string();
    assert_eq!(file_token(&scan.snapshot), original);

    // A trusted embedding can publish a report to another saved row. Its old stamps cannot follow it.
    culprit_workspace::reports::save_for_connection(&ws, "staging", &scan).unwrap();
    let replayed = ws.reports().latest("staging", Default::default()).unwrap().unwrap();
    assert_eq!(file_token(&replayed.snapshot), right.stamp(SensitiveKind::FilePath, &file).unwrap().to_string());
    assert_ne!(file_token(&replayed.snapshot), original);
    ws.connections().rename("shop", "renamed").unwrap();
    let renamed = ws.agent_read("renamed").unwrap().identity_masker().unwrap();
    assert_eq!(renamed.stamp(SensitiveKind::FilePath, &file).unwrap().to_string(), original);
}

#[tokio::test]
async fn saved_digest_rejects_another_owner_and_deferred_collections_drop_supplied_stamps() {
    use culprit_model::{RedactionStamps, RedactionToken};

    let home = tempfile::tempdir().unwrap();
    let ws = provisioned_workspace(
        &home.path().join("workspace"),
        Arc::new(Memory::default()),
        fixture_snapshot_with_canaries("deferred"),
        false,
    );
    let mut scan = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let path = ws.reports().directory("shop").unwrap().join(format!("{}.json", scan.snapshot.id));
    let original = scan.snapshot.pressure.as_ref().unwrap().files[0].name_token.clone().unwrap();
    let evidence = scan.evidence.as_mut().unwrap();
    // Distinct claims force the deferred-collection path instead of same-as-input compression.
    for (copy, digit) in [(evidence.input.as_mut(), "a"), (evidence.collected.as_deref_mut().unwrap(), "b")] {
        let forged = RedactionToken::parse(&format!("redacted-{}", digit.repeat(64))).unwrap();
        copy.redaction_stamps = Some(RedactionStamps::shared());
        copy.pressure.as_mut().unwrap().files[0].name_token = Some(forged);
    }
    let local = ws.require_local_saved_report("shop").unwrap();
    culprit_workspace::reports::save_for_connection(&ws, "shop", &scan).unwrap();
    let replayed = local.report().unwrap().unwrap();
    assert_eq!(replayed.snapshot.pressure.as_ref().unwrap().files[0].name_token.as_ref(), Some(&original));
    culprit_workspace::reports::save_for_connection(&ws, "shop", &replayed).unwrap();
    let again = local.report().unwrap().unwrap();
    assert_eq!(again.snapshot.pressure.as_ref().unwrap().files[0].name_token.as_ref(), Some(&original));

    let mut unowned = serde_json::to_value(&scan).unwrap();
    std::fs::write(&path, serde_json::to_vec(&unowned).unwrap()).unwrap();
    let (selected, ()) = local.select(|_| Ok(())).unwrap().unwrap();
    for report in [selected, local.report().unwrap().unwrap()] {
        let collection = report.evidence.as_ref().unwrap().collected.as_ref().unwrap();
        assert!(collection.redaction_stamps.is_none());
        assert!(collection.pressure.as_ref().unwrap().files[0].name_token.is_none());
    }
    for owner in [serde_json::json!("0".repeat(64)), serde_json::Value::Null] {
        unowned["_culprit_owner"] = owner;
        std::fs::write(&path, serde_json::to_vec(&unowned).unwrap()).unwrap();
        assert!(ws.reports().latest("shop", Default::default()).is_err());
        assert!(
            ws.reports()
                .digest(culprit_workspace::DigestOptions {
                    name: Some("shop"),
                    report: None,
                    since: None,
                    top: 5,
                    top_queries: 5
                })
                .is_err()
        );
        assert!(local.report().is_err());
        assert!(local.select(|_| Ok(())).is_err());
    }
}

#[tokio::test]
async fn missing_or_deleted_workspace_key_refuses_scan_and_digest_without_fallback() {
    let home = tempfile::tempdir().unwrap();
    let unprovisioned_dir = home.path().join("unprovisioned");
    let base = fixture_snapshot_with_canaries("unprovisioned-canary");

    // 1. Unprovisioned workspace (open_in without create_in) refuses scan with PermissionDenied.
    let unprovisioned = Workspace::open_in(&unprovisioned_dir, Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::MSSQL,
            ProviderRegistration::new(
                engine_ids::MSSQL,
                Arc::new({
                    let snapshot = base.clone();
                    move |_, _| Ok(Box::new(ReplayProvider(snapshot.clone())) as Box<dyn Provider>)
                }),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    unprovisioned
        .connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "mssql://reader@private-db-host.canary.invalid:14333/culprit_demo".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let scan_err = crate::observed::run(&unprovisioned, ProviderReadKind::Scan, async |operation| {
        unprovisioned.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(scan_err.code, ErrorCode::PermissionDenied);
    assert!(!unprovisioned_dir.join(".redaction/key-id").exists(), "missing key must not be auto-created");

    // 2. Unprovisioned workspace also refuses digest with PermissionDenied.
    let snapshot_file = home.path().join("raw.json");
    std::fs::write(&snapshot_file, serde_json::to_vec(&base).unwrap()).unwrap();
    let digest_err = unprovisioned
        .reports()
        .digest(culprit_workspace::DigestOptions {
            name: None,
            report: Some(&snapshot_file),
            since: None,
            top: 5,
            top_queries: 5,
        })
        .unwrap_err();
    assert_eq!(digest_err.code, ErrorCode::PermissionDenied);

    // 3. A provisioned workspace whose secret was later deleted refuses scan and digest.
    let provisioned_dir = home.path().join("provisioned");
    let store = Arc::new(Memory::default());
    let ws = provisioned_workspace(&provisioned_dir, store.clone(), base, false);
    let canonical = provisioned_dir.canonicalize().unwrap();
    let account =
        format!("workspace-redaction:{}", culprit_model::plan::digest(canonical.as_os_str().as_encoded_bytes()));
    store.delete(&account).unwrap();
    let deleted_scan_err = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(deleted_scan_err.code, ErrorCode::PermissionDenied);
    let deleted_digest_err = ws
        .reports()
        .digest(culprit_workspace::DigestOptions {
            name: None,
            report: Some(&snapshot_file),
            since: None,
            top: 5,
            top_queries: 5,
        })
        .unwrap_err();
    assert_eq!(deleted_digest_err.code, ErrorCode::PermissionDenied);
}

#[test]
fn sharing_an_admitted_label_preserves_original_capture_ids_keys_and_digest() {
    use culprit_core::{Observation, ObservationBody, telemetry::*};
    use culprit_model::{
        CaptureIdentity, CaptureRevision, MeasurementScope,
        coverage::StateSourceCoverage,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        plan::digest,
        time::SourceContinuity,
    };
    use culprit_model::{RedactionToken, SensitiveValue, shared_sensitive_label};
    use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, SourcePartition};

    let native_id = "instance-41";
    let native = NativeIdentity::new(native_id);
    let target = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("namespace-7"),
        native: native.clone(),
    };
    let source = "private-native-reader";
    let description = CollectionDescription {
        target: CollectionTarget::Shared(target.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(target), epoch: Some("epoch-3".into()) },
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2026-11-18T12:00:00Z".into(),
            observed_until: "2026-11-18T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(source.into(), 1)],
        }),
    };
    let sample = NativeCounterSet {
        identity: native,
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "count",
            1,
            CounterUnit::Count,
            MeasurementScope::Server,
            "catalog",
            "entries",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    let observation = Observation::sample(source, sample.key().unwrap(), ObservationBody::CounterSet(Box::new(sample)));
    let capture = CaptureIdentity {
        observation_id: "a".repeat(32),
        revision: Some(CaptureRevision {
            outbox_id: "test-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&description.target.engine()).unwrap();
    let exported =
        ExportedRecord::new_in(&description, &capture, TelemetryRecord::Operational(observation.clone()), engine)
            .unwrap();
    let reference = DiagnosticCaptureRef {
        capture,
        manifest_sha256: digest(b"immutable manifest"),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    let position = CapturedSnapshotPosition::from_export(&exported, 0).unwrap();
    let original = culprit_core::telemetry::VerifiedOperationalRead::captured(
        description,
        reference,
        vec![position],
        vec![observation],
        true,
    )
    .unwrap()
    .into_read();
    let before = serde_json::to_vec(&original).unwrap();
    let references = original.captured_references().unwrap();
    let original_key = original.observations[0].key.clone();

    // Only the display copy carries the stamp. The authenticated operand remains the original.
    let token = RedactionToken::parse(&format!("redacted-{}", "c".repeat(64))).unwrap();
    let raw = SensitiveValue { token: Some(token.clone()), plain: Some(original.description.source.clone()) };
    let shared = raw.clone().into_shared();
    assert_eq!(shared_sensitive_label(&shared), token.as_str());
    assert_eq!(shared.token, raw.token);
    assert!(shared.plain.is_none());
    assert_eq!(original.origin.capture.capture.observation_id, "a".repeat(32));
    let row = &original.observations[0];
    let ObservationBody::CounterSet(counters) = &row.body else {
        panic!("expected the original counter set");
    };
    assert_eq!(counters.identity.id, native_id);
    assert_eq!(row.key, original_key);
    assert_eq!(original.captured_references().unwrap(), references);
    let after = serde_json::to_vec(&original).unwrap();
    assert_eq!(digest(&before), digest(&after));
    assert_eq!(before, after);
}

#[tokio::test]
async fn a_finding_is_exported_by_its_own_id() {
    use culprit_model::plan::export::{ExportFormat, ExportOptions};

    let home = tempfile::tempdir().unwrap();
    let ws = provisioned_workspace(
        &home.path().join("workspace"),
        Arc::new(Memory::default()),
        fixture_snapshot_with_canaries("export-private-label"),
        false,
    );
    let scan = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let finding = scan.findings.iter().find(|f| f.check == "missing-index").unwrap();
    let id = finding.id.to_string();
    let (replay, selected) = ws
        .reports()
        .select_from_latest("shop", Default::default(), |view| Ok(view.finding_index_as_published(&id)))
        .unwrap()
        .unwrap();
    assert_eq!(replay.findings[selected.unwrap()].id, finding.id);
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let options = ExportOptions::default();
        let file = ws.reports().export_finding("shop", Default::default(), &id, format, &options).unwrap();
        assert!(file.contents.contains(&id));
    }
}

#[tokio::test]
async fn owned_selection_and_route_replay_preserve_stamps_only_with_provenance_and_workspace_key() {
    use culprit_model::plan::export::{ExportFormat, ExportOptions};

    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("workspace");
    let store = Arc::new(Memory::default());
    let base = fixture_snapshot_with_canaries("export-canary-7");
    let ws = provisioned_workspace(&dir, store.clone(), base, false);

    let scan = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let report_id = scan.snapshot.id.clone();
    let storage_finding =
        scan.findings.iter().find(|finding| finding.check == "storage-capacity").expect("storage-capacity finding");
    let storage_id = storage_finding.id.as_str().to_owned();
    let file_token = scan.snapshot.pressure.as_ref().unwrap().files[0]
        .name_token
        .as_ref()
        .expect("workspace-stamped file token")
        .as_str()
        .to_owned();
    assert!(file_token.starts_with("redacted-"));
    assert_eq!(file_token.len(), "redacted-".len() + 64);

    // A real token does not exempt the text around it.
    let forged = format!("redacted-{}", "3".repeat(64));
    let mut untrusted = storage_finding.clone();
    untrusted.facts.base.messages.title = None;
    untrusted.title = format!("{file_token} and {forged} used 4729 bytes");
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_core::ResolvedSnapshot::resolve(&scan.snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_finding_in(&untrusted, &admitted).unwrap();
    assert_eq!(shared.title, "…");

    // 1. Workspace-owned selection, finding export, and route replay keep keyed stamps when
    //    both `_culprit_owner` and the workspace redaction key are valid.
    let (latest_selected, latest_index) = ws
        .reports()
        .select_from_latest("shop", Default::default(), |view| Ok(view.finding_index(&storage_id)))
        .unwrap()
        .unwrap();
    assert!(latest_index.is_some());
    assert!(latest_selected.snapshot.redaction_stamps.is_some());
    assert!(latest_selected.snapshot.pressure.as_ref().unwrap().files[0].name_token.is_some());

    let (at_selected, at_index) =
        ws.reports().select_at("shop", &report_id, |view| Ok(view.finding_index(&storage_id))).unwrap();
    assert!(at_index.is_some());
    assert!(at_selected.snapshot.redaction_stamps.is_some());
    assert!(at_selected.snapshot.pressure.as_ref().unwrap().files[0].name_token.is_some());

    let redacted_opts = ExportOptions { redact: true, ..ExportOptions::default() };
    for exported in [
        ws.reports()
            .export_finding("shop", Default::default(), &storage_id, ExportFormat::Markdown, &redacted_opts)
            .unwrap(),
        ws.reports()
            .export_finding(
                "shop",
                culprit_workspace::ReportTarget::Exact(&report_id),
                &storage_id,
                ExportFormat::Markdown,
                &redacted_opts,
            )
            .unwrap(),
    ] {
        assert_eq!(exported.name, "storage-capacity.md");
        assert!(exported.contents.contains("/private/vol/export-canary-7"), "hid the file:\n{}", exported.contents);
    }

    let local = ws.require_local_saved_report("shop").unwrap();
    let routed_report = local.report().unwrap().unwrap();
    assert!(routed_report.snapshot.redaction_stamps.is_some());
    let (routed_selected, routed_index) = local.select(|view| Ok(view.finding_index(&storage_id))).unwrap().unwrap();
    assert!(routed_index.is_some());
    assert!(routed_selected.snapshot.redaction_stamps.is_some());

    // 2. External file selection always detaches stamps even if the file lives on disk with stamps.
    let report_path = ws.reports().directory("shop").unwrap().join(format!("{report_id}.json"));
    let (external_report, ()) = ws.reports().select_from_file(&report_path, |_| Ok(())).unwrap();
    assert!(external_report.snapshot.redaction_stamps.is_none());
    assert!(external_report.snapshot.pressure.as_ref().unwrap().files[0].name_token.is_none());

    // 3. Removing `_culprit_owner` provenance forces every route and saved selection path to detach stamps.
    let original_bytes = std::fs::read(&report_path).unwrap();
    let mut unowned: serde_json::Value = serde_json::from_slice(&original_bytes).unwrap();
    assert!(unowned.as_object_mut().unwrap().remove("_culprit_owner").is_some());
    std::fs::write(&report_path, serde_json::to_vec(&unowned).unwrap()).unwrap();

    for report in [
        local.report().unwrap().unwrap(),
        local.select(|_| Ok(())).unwrap().unwrap().0,
        ws.reports().select_from_latest("shop", Default::default(), |_| Ok(())).unwrap().unwrap().0,
        ws.reports().select_at("shop", &report_id, |_| Ok(())).unwrap().0,
    ] {
        assert!(report.snapshot.redaction_stamps.is_none(), "unowned file must detach stamps");
        assert!(report.snapshot.pressure.as_ref().unwrap().files[0].name_token.is_none());
    }

    // 4. An owned replay must fail before selection when the secret has been removed.
    std::fs::write(&report_path, &original_bytes).unwrap();
    let canonical = dir.canonicalize().unwrap();
    let account =
        format!("workspace-redaction:{}", culprit_model::plan::digest(canonical.as_os_str().as_encoded_bytes()));
    store.delete(&account).unwrap();

    let never_select = |_: culprit_workspace::ReportSelection<'_>| -> culprit_model::Result<()> {
        panic!("selection must not see an owned report without its key")
    };
    for error in [
        local.report().err().unwrap(),
        local.select(never_select).err().unwrap(),
        ws.reports().select_from_latest("shop", Default::default(), never_select).err().unwrap(),
        ws.reports().select_at("shop", &report_id, never_select).err().unwrap(),
        ws.reports().at("shop", &report_id).err().unwrap(),
        ws.agent_read("shop").unwrap().identity_masker().err().unwrap(),
        ws.agent_read("shop").unwrap().audit_statement("SELECT 1", &[]).err().unwrap(),
    ] {
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(error.message, culprit_model::t!("engine.secrets.redaction_key_unavailable"));
    }
    assert!(store.get(&account).unwrap().is_none());
    let (detached, ()) = ws.reports().select_from_file(&report_path, |_| Ok(())).unwrap();
    assert!(detached.snapshot.redaction_stamps.is_none());
    assert!(detached.snapshot.pressure.as_ref().unwrap().files[0].name_token.is_none());
}
