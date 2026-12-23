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
async fn workspace_key_is_stable_across_scans_and_reopen_distinct_across_workspaces_and_kinds_and_leaks_nothing() {
    let home = tempfile::tempdir().unwrap();
    let dir_a = home.path().join("workspace-a");
    let dir_b = home.path().join("workspace-b");
    let store_a = Arc::new(Memory::default());
    let store_b = Arc::new(Memory::default());

    let shared_canary = "canary-shared-identifier-42";
    let base = fixture_snapshot_with_canaries(shared_canary);

    let ws_a1 = provisioned_workspace(&dir_a, store_a.clone(), base.clone(), false);
    let ws_b = provisioned_workspace(&dir_b, store_b.clone(), base.clone(), false);

    let scan_a1 = crate::observed::run(&ws_a1, ProviderReadKind::Scan, async |operation| {
        ws_a1.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();

    // Reopen workspace A with the same durable secret store and scan again.
    let ws_a2 = provisioned_workspace(&dir_a, store_a.clone(), base.clone(), true);
    let scan_a2 = crate::observed::run(&ws_a2, ProviderReadKind::Scan, async |operation| {
        ws_a2.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();

    let scan_b = crate::observed::run(&ws_b, ProviderReadKind::Scan, async |operation| {
        ws_b.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();

    let roster = culprit_portable_roster::builtin_roster();
    let redact = |snap: &Snapshot| {
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(snap, &roster).unwrap())
            .unwrap()
    };
    let shared_a1 = redact(&scan_a1.snapshot);
    let shared_a2 = redact(&scan_a2.snapshot);
    let shared_b = redact(&scan_b.snapshot);

    // 1. Same identity gives the same token within a workspace (across scans and reopen).
    assert_eq!(shared_a1.identity, shared_a2.identity);
    assert_eq!(shared_a1.pressure.as_ref().unwrap().files[0].name, shared_a2.pressure.as_ref().unwrap().files[0].name);
    assert_eq!(
        shared_a1.pressure.as_ref().unwrap().replicas[0].name,
        shared_a2.pressure.as_ref().unwrap().replicas[0].name
    );

    // 2. Two workspace keys give different tokens for the exact same identities.
    assert_ne!(shared_a1.identity, shared_b.identity);
    assert_ne!(shared_a1.pressure.as_ref().unwrap().files[0].name, shared_b.pressure.as_ref().unwrap().files[0].name);
    assert_ne!(
        shared_a1.pressure.as_ref().unwrap().replicas[0].name,
        shared_b.pressure.as_ref().unwrap().replicas[0].name
    );

    // 3. Two identity kinds give different tokens for the same string (`instance` [Node], `incarnation` [Incarnation], `replica` [Replica]).
    let id_a1 = shared_a1.identity.as_ref().unwrap();
    let DatabaseLocation::Server { host: host_token, instance: Some(node_token), .. } = &id_a1.location else {
        panic!("expected redacted server identity")
    };
    let incarnation_token = id_a1.incarnation.as_ref().unwrap();
    let replica_token = &shared_a1.pressure.as_ref().unwrap().replicas[0].name;
    for token in [host_token, node_token, incarnation_token, replica_token] {
        assert!(token.starts_with("redacted-"), "expected canonical token, got {token}");
        assert_eq!(token.len(), "redacted-".len() + 64, "token must be 256 bits (>= 128 bits)");
    }
    assert_ne!(node_token, incarnation_token, "Node vs Incarnation must be domain-separated");
    assert_ne!(node_token, replica_token, "Node vs Replica must be domain-separated");
    assert_ne!(incarnation_token, replica_token, "Incarnation vs Replica must be domain-separated");

    // 4. The file's private context must be projected before any evidence key is built.
    let raw_file = &scan_a1.snapshot.pressure.as_ref().unwrap().files[0];
    let shared_file = &shared_a1.pressure.as_ref().unwrap().files[0];
    let identities = culprit_model::resources::StorageIdentities::new(
        &scan_a1.snapshot.server.database,
        scan_a1.snapshot.redaction_stamps.as_ref(),
    );
    assert!(culprit_model::signals::file_reference_key(&raw_file.reference()).is_err());
    assert_eq!(
        identities.key(&raw_file.reference()).unwrap(),
        culprit_model::signals::file_reference_key(&shared_file.reference()).unwrap()
    );

    // 5. Original and shared storage findings agree. A digest after reopen uses the same public selectors.
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let shared_report = culprit_core::analysis::analyze_admitted(shared_a1.clone(), &[], &roster, owner).unwrap();
    let masker = culprit_workspace::presentation::mask::IdentityMasker::for_report(&scan_a1);
    let digest = ws_a2
        .reports()
        .digest(culprit_workspace::DigestOptions {
            name: Some("shop"),
            report: None,
            since: None,
            top: 5,
            top_queries: 5,
        })
        .unwrap();
    assert_eq!(digest.identity, shared_a2.identity);
    for check in ["slow-storage", "storage-capacity"] {
        let raw_finding = scan_a1.findings.iter().find(|f| f.check == check).expect(check);
        let shared_finding = shared_report.findings.iter().find(|f| f.check == check).expect(check);
        assert_eq!(raw_finding.id, shared_finding.id, "{check} finding ID must stay stable across sharing");
        let public_id = culprit_workspace::presentation::mask::mask_finding_id_for_redaction(raw_finding, &masker);
        assert!(digest.findings.iter().any(|finding| finding.id == public_id), "{check} digest selector changed");
    }

    // 6. Public outputs contain neither cleartext labels nor independently guessable digests of them.
    let canonical_a = dir_a.canonicalize().unwrap();
    let account =
        format!("workspace-redaction:{}", culprit_model::plan::digest(canonical_a.as_os_str().as_encoded_bytes()));
    let stored_secret = store_a.get(&account).unwrap().expect("workspace redaction secret exists");
    // Avoid calling expose_secret outside redaction_ingress; inspect the persisted key-id marker instead,
    // and ensure the raw secret cannot leak by also checking with a controlled key in unit tests.
    let _ = stored_secret;
    let serialized_snapshot = serde_json::to_string(&shared_a1).unwrap();
    let serialized_report = serde_json::to_string(&shared_report).unwrap();
    let serialized_digest = serde_json::to_string(&digest).unwrap();
    for blob in [&serialized_snapshot, &serialized_report, &serialized_digest] {
        for canary in ["private-db-host.canary.invalid", shared_canary, "/private/vol/", "private-replica-error-canary"]
        {
            assert!(!blob.contains(canary), "cleartext canary leaked: {canary}");
        }
        for guess in
            ["private-db-host.canary.invalid", "private-db-host.canary.invalid:14333", shared_canary, &raw_file.name]
        {
            let unkeyed = culprit_model::plan::digest(guess.as_bytes());
            assert!(!blob.contains(&unkeyed[..32]), "shared data exposed an unkeyed label digest");
        }
    }
}

#[tokio::test]
async fn provider_claims_of_shared_or_preissued_labels_cannot_reach_saved_or_replayed_identities() {
    use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind};

    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("workspace");
    let store = Arc::new(Memory::default());
    let forged = RedactionToken::parse(&format!("redacted-{}", "3".repeat(64))).unwrap();
    let mut snapshot = fixture_snapshot_with_canaries(forged.as_str());
    snapshot.redaction_stamps = Some(RedactionStamps::shared());
    snapshot.pressure.as_mut().unwrap().files[0].name_token = Some(forged.clone());
    for space in snapshot.spaces_mut() {
        space.name_token = Some(forged.clone());
    }
    let ws = provisioned_workspace(&dir, store.clone(), snapshot.clone(), false);
    let live = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let reopened = provisioned_workspace(&dir, store, snapshot, true);
    let replay = reopened.reports().latest("shop", Default::default()).unwrap().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let share = |report: &culprit_core::Report| {
        let original = report.evidence.as_ref().unwrap().collected.as_ref().unwrap();
        assert!(original.redaction_stamps.is_none());
        assert!(original.pressure.as_ref().unwrap().files[0].name_token.is_none());
        let issued = report.snapshot.redaction_stamps.as_ref().unwrap().lookup();
        assert!(!issued.is_already_shared());
        let node = issued.token(SensitiveKind::Node, forged.as_str()).unwrap();
        assert_ne!(node, &forged);
        let file = &report.snapshot.pressure.as_ref().unwrap().files[0];
        let token = issued.token(SensitiveKind::FilePath, &file.name).unwrap();
        assert_eq!(file.name_token.as_ref(), Some(token));
        assert_ne!(token, &forged);
        let admitted = culprit_core::ResolvedSnapshot::resolve(&report.snapshot, &roster).unwrap();
        let shared = culprit_core::redact::redact_snapshot_in(&admitted).unwrap();
        let wire = serde_json::to_string(&shared).unwrap();
        assert!(!wire.contains(forged.as_str()));
        assert!(wire.contains(node.as_str()));
        assert!(wire.contains(token.as_str()));
        let read: Snapshot = serde_json::from_str(&wire).unwrap();
        let checked = culprit_core::ResolvedSnapshot::resolve(&read, &roster).unwrap();
        let twice = culprit_core::redact::redact_snapshot_in(&checked).unwrap();
        assert_eq!(shared.identity, twice.identity);
        assert_eq!(shared.pressure.as_ref().unwrap().files, twice.pressure.as_ref().unwrap().files);
        (node.clone(), token.clone())
    };
    assert_eq!(share(&live), share(&replay));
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
        assert_ne!(left.mask(kind, "same-label"), right.mask(kind, "same-label"), "{kind:?}");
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
    let original = left.mask(SensitiveKind::FilePath, &file);
    assert_eq!(file_token(&scan.snapshot), original);

    // A trusted embedding can publish a report to another saved row. Its old stamps cannot follow it.
    culprit_workspace::reports::save_for_connection(&ws, "staging", &scan).unwrap();
    let replayed = ws.reports().latest("staging", Default::default()).unwrap().unwrap();
    assert_eq!(file_token(&replayed.snapshot), right.mask(SensitiveKind::FilePath, &file));
    assert_ne!(file_token(&replayed.snapshot), original);
    ws.connections().rename("shop", "renamed").unwrap();
    let renamed = ws.agent_read("renamed").unwrap().identity_masker().unwrap();
    assert_eq!(renamed.mask(SensitiveKind::FilePath, &file), original);
}

#[test]
fn an_external_digest_cannot_assert_its_own_shared_tokens() {
    use culprit_model::{RedactionStamps, RedactionToken};

    let home = tempfile::tempdir().unwrap();
    let mut snapshot = fixture_snapshot_with_canaries("external");
    let ws =
        provisioned_workspace(&home.path().join("workspace"), Arc::new(Memory::default()), snapshot.clone(), false);
    let forged = format!("redacted-{}", "1".repeat(64));
    let identity = snapshot.identity.as_mut().unwrap();
    let DatabaseLocation::Server { host, port, .. } = &mut identity.location else { unreachable!() };
    host.clone_from(&forged);
    *port = 1;
    snapshot.redaction_stamps = Some(RedactionStamps::shared());
    snapshot.pressure.as_mut().unwrap().files[0].name_token = Some(RedactionToken::parse(&forged).unwrap());
    let path = home.path().join("imported.json");
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let digest = || {
        ws.reports()
            .digest(culprit_workspace::DigestOptions {
                name: None,
                report: Some(&path),
                since: None,
                top: 5,
                top_queries: 5,
            })
            .unwrap()
    };
    let first = digest();
    assert_eq!(first.identity, digest().identity, "the same imported bytes must yield stable labels");
    let DatabaseLocation::Server { host, .. } = &first.identity.as_ref().unwrap().location else { unreachable!() };
    assert!(RedactionToken::parse(host).is_ok());
    assert_ne!(host, &forged);
    assert!(!serde_json::to_string(&first).unwrap().contains(&forged));
}

#[tokio::test]
async fn digest_links_follow_verified_ownership_and_the_detached_directory() {
    use std::{collections::BTreeSet, path::Path};

    let home = tempfile::tempdir().unwrap();
    let ws = provisioned_workspace(
        &home.path().join("workspace"),
        Arc::new(Memory::default()),
        fixture_snapshot_with_canaries("digest-link"),
        false,
    );
    let scan = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("shop", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let saved = ws.reports().directory("shop").unwrap().join(format!("{}.json", scan.snapshot.id));
    let imported = home.path().join("source.json");
    std::fs::copy(&saved, &imported).unwrap();
    let links = |report: Option<&Path>, since: Option<&Path>| {
        let digest = ws
            .reports()
            .digest(culprit_workspace::DigestOptions { name: Some("shop"), report, since, top: 100, top_queries: 5 })
            .unwrap();
        let ids = digest
            .findings
            .into_iter()
            .filter(|finding| finding.check == "duplicate-index")
            .map(|finding| finding.id)
            .collect::<BTreeSet<_>>();
        assert!(ids.len() >= 2);
        for id in &ids {
            assert!(culprit_model::RedactionToken::parse(id.strip_prefix("duplicate-index:").unwrap()).is_ok());
        }
        ids
    };
    let owned = links(None, None);
    let explicit = links(Some(&saved), None);
    let detached = links(Some(&imported), None);
    assert!(owned.is_disjoint(&explicit));
    assert!(owned.is_disjoint(&detached));
    assert!(explicit.is_disjoint(&detached));
    // A user-supplied previous scan forces a detached comparison even if the
    // current scan's owner is verified and the baseline claims the same owner.
    assert_eq!(links(None, Some(&imported)), explicit);
    assert_eq!(links(None, None), owned);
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
async fn finding_exports_reuse_the_published_route_token_and_require_a_current_query_grant_for_originals() {
    use culprit_model::plan::export::{ExportFormat, ExportOptions};
    use culprit_workspace::presentation::mask::{IdentityMasker, mask_finding_id_for_redaction};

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
    let stats = ws.agent_read("shop").unwrap();
    assert_eq!(stats.access(), AgentAccess::Stats);
    let public_id = mask_finding_id_for_redaction(finding, &stats.identity_masker().unwrap());
    assert!(public_id.starts_with("missing-index:redacted-"));
    let raw = ExportOptions { redact: false, ..Default::default() };
    let masked = ExportOptions::default();
    let denied = stats.export_finding(&public_id, ExportFormat::Markdown, &raw).unwrap_err();
    assert_eq!(denied.code, ErrorCode::NotFound);
    assert!(stats.current_grant().unwrap().is_some(), "a denied original read cannot revoke the stats route");
    assert_eq!(mask_finding_id_for_redaction(finding, &IdentityMasker::for_report(&scan)), public_id);
    let (replay, selected) = ws
        .reports()
        .select_from_latest("shop", Default::default(), |view| Ok(view.finding_index_as_published(&public_id)))
        .unwrap()
        .unwrap();
    assert_eq!(replay.findings[selected.unwrap()].id, finding.id);
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        for file in [
            stats.export_finding(&public_id, format, &masked).unwrap(),
            ws.reports().export_finding("shop", Default::default(), &public_id, format, &masked).unwrap(),
        ] {
            assert!(file.contents.contains(&public_id));
            assert!(!file.contents.contains(finding.id.as_str()));
        }
    }

    ws.set_agent_access("shop", AgentAccess::Query).unwrap();
    let granted = ws.agent_read("shop").unwrap();
    let original = granted.export_finding(&public_id, ExportFormat::Markdown, &raw).unwrap();
    assert!(original.contents.contains(finding.id.as_str()));
    ws.set_agent_access("shop", AgentAccess::Stats).unwrap();
    let stale = granted.export_finding(&public_id, ExportFormat::Markdown, &raw).unwrap_err();
    assert_eq!(stale.code, ErrorCode::NotFound);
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

    // A real token does not exempt other token-shaped strings in the same finding.
    let forged = format!("redacted-{}", "3".repeat(64));
    let mut untrusted = storage_finding.clone();
    untrusted.facts.base.messages.title = None;
    untrusted.title = format!("{file_token} and {forged} used 4729 bytes");
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_core::ResolvedSnapshot::resolve(&scan.snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_finding_in(&untrusted, &admitted).unwrap();
    assert!(shared.title.contains(&file_token));
    assert!(!shared.title.contains(&forged));
    // The token's own digits are random, so they can hold any number.
    let around_the_token = shared.title.replace(&file_token, "");
    assert!(!around_the_token.contains("4729"), "{around_the_token}");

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
        assert!(exported.contents.contains(&file_token), "expected keyed token in export:\n{}", exported.contents);
        assert!(!exported.contents.contains("[redacted]"), "must not collapse keyed token:\n{}", exported.contents);
        assert!(!exported.contents.contains("/private/vol/"), "cleartext leaked:\n{}", exported.contents);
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
