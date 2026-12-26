//! Startup composition reaches canonical saved originals without constructing a native provider or a warehouse.

use culprit_model::{coverage::StateSourceCoverage, error::Error, identity::NativeIdentity, plan::digest};
use culprit_protocol::{CollectionStatus, CollectionTarget, SourcePartition, TelemetryStream};
mod blocking;
mod cdc;
mod change_feed;
mod full_text_populations;
mod grant_output;
mod hyperscale_log_components;
mod participant_context;
mod replication;
mod rowgroups_backup;
mod snapshots;
mod source_overhead;
mod table_memory;
mod tempdb_metadata_memory;
use super::*;
use clap::Parser;
use culprit_core::telemetry::*;
use culprit_model::{AuthKind, coverage::SourceState};
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
use culprit_workspace::fixture_admission::recorded::page_server_read_evidence_cases;
use culprit_workspace::{LocalCaptureAnalysisKind, NewConnection, OutboxCaptureReader, ProviderRegistration};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn local_originals_require_one_explicit_startup_directory_and_never_per_tool_source_configuration() {
    let cli = crate::Cli::try_parse_from([
        "culprit",
        "mcp",
        "--evidence-outbox",
        "owned-outbox",
        "--connection",
        "local-evidence",
    ])
    .unwrap();
    let crate::Command::Mcp(args) = cli.command else { panic!("MCP startup") };
    assert_eq!(args.evidence_outbox, Some(PathBuf::from("owned-outbox")));
    assert_eq!(args.connections, ["local-evidence"]);
    let cli = crate::Cli::try_parse_from(["culprit", "mcp"]).unwrap();
    let crate::Command::Mcp(args) = cli.command else { panic!("MCP startup") };
    assert!(args.evidence_outbox.is_none());
}

/// A report that only SQL Server has, as an agent asks for it.
fn own(kind: MssqlReportKind) -> LocalCaptureAnalysisKind {
    LocalCaptureAnalysisKind::Engine(culprit_core::EngineReportKind::Mssql(kind))
}

/// These cases submit original observation IDs and compare the original bounded fields.
/// Extend the recorded change capture while preserving its exact source identity and row keys.
fn repeat_change_errors(
    source: &mut CollectionDescription,
    mut records: Vec<TelemetryRecord>,
    count: u32,
) -> Vec<TelemetryRecord> {
    use culprit_core::{
        ObservationBody,
        facts::{EngineFact, MssqlFact},
    };
    let template = records
        .iter()
        .find_map(|record| {
            let TelemetryRecord::Operational(row) = record else { return None };
            let ObservationBody::Engine(EngineFact::Mssql(fact)) = &row.body else { return None };
            let error = match fact {
                MssqlFact::MssqlCdc(point) => json!(point.data)["kind"] == "error",
                MssqlFact::MssqlChangeFeed(point) => json!(point.data)["kind"] == "error",
                _ => false,
            };
            error.then_some(row)
        })
        .expect("one recorded processing error")
        .clone();
    records.retain(|record| !matches!(record,TelemetryRecord::Operational(row) if row.source==template.source));
    for position in 1..=count {
        let mut row = template.clone();
        let ObservationBody::Engine(EngineFact::Mssql(fact)) = &mut row.body else { unreachable!() };
        row.key = match fact {
            MssqlFact::MssqlCdc(point) => {
                point.position = position;
                point.key().unwrap()
            }
            MssqlFact::MssqlChangeFeed(point) => {
                point.position = position;
                point.key().unwrap()
            }
            _ => unreachable!(),
        };
        records.push(TelemetryRecord::Operational(row));
    }
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { unreachable!() };
    header.records = records.len().try_into().unwrap();
    header.sources.iter_mut().find(|source| source.source == template.source.as_str()).unwrap().records = count;
    records
}

fn server(fixture: &LocalCaptureFixture, native_calls: Arc<AtomicUsize>) -> culprit_mcp::CulpritMcp {
    server_and_workspace(fixture, native_calls, Arc::new(culprit_portable_roster::builtin_roster()), AgentAccess::Query)
        .0
}

fn server_and_workspace(
    fixture: &LocalCaptureFixture,
    native_calls: Arc<AtomicUsize>,
    roster: Arc<culprit_model::Roster>,
    access: AgentAccess,
) -> (culprit_mcp::CulpritMcp, Arc<Workspace>) {
    let engine = fixture
        .manifest
        .description
        .as_ref()
        .map_or(culprit_portable_roster::engine_ids::MSSQL, |source| source.target.engine());
    let input = match engine.as_str() {
        "mssql" => "Server=localhost,14333;Database=fixture",
        "postgres" => "postgres://reader@localhost/fixture",
        "mysql" => "mysql://reader@localhost/fixture",
        _ => panic!("the local capture fixture needs a saved {engine:?} connection"),
    };
    let workspace = Workspace::create_in(
        // The process remembers the grants of each folder, so a second grant for this capture needs another one.
        fixture.directory.parent().unwrap().join(format!("workspace-{access:?}")),
        roster.clone(),
        Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap()
    .with_provider(
        engine.clone(),
        ProviderRegistration::new(
            engine.clone(),
            Arc::new(move |_, _context| {
                native_calls.fetch_add(1, Ordering::SeqCst);
                Err(Error::internal("offline analysis must not construct a native provider"))
            }),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "local-evidence".into(),
            input: input.into(),
            engine: Some(engine),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    culprit_workspace::store::Store::new(workspace.paths())
        .update("local-evidence", |row| row.id = "local-evidence".into())
        .unwrap();
    workspace.set_agent_access("local-evidence", access).unwrap();
    restore_fixture_generation(&workspace);
    assert_eq!(workspace.agent_access("local-evidence").unwrap(), access);
    let reader =
        OutboxCaptureReader::directory(fixture.directory.clone(), CompletedCaptureBudget::default(), roster).unwrap();
    let workspace = Arc::new(workspace);
    let server = culprit_mcp::CulpritMcp::new(workspace.clone(), culprit_mcp::Options::default())
        .with_local_captures(Arc::new(reader));
    (server, workspace)
}

fn restore_fixture_generation(workspace: &Workspace) {
    // The originals already carry a sealed test generation. Restore its matching saved authority
    // while keeping the real declaration fingerprint and counter high-water mark.
    let path = workspace.paths().connections_file().with_extension("generations.json");
    let mut authority: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let generation = culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION;
    let (nonce, counter) = generation.split_once('-').unwrap();
    authority["rows"]["local-evidence"]["nonce"] = json!(nonce);
    authority["rows"]["local-evidence"]["generation"] = json!(u64::from_str_radix(counter, 16).unwrap());
    std::fs::write(path, serde_json::to_vec(&authority).unwrap()).unwrap();
    let captured = workspace.agent_read("local-evidence").unwrap();
    assert_eq!(captured.local_capture_route().generation, generation);
}

async fn call(server: &culprit_mcp::CulpritMcp, id: &str) -> (bool, serde_json::Value) {
    analyze(
        server,
        id,
        culprit_workspace::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PageServerReads,
        ),
    )
    .await
}
async fn analyze(
    server: &culprit_mcp::CulpritMcp,
    id: &str,
    analysis: culprit_workspace::LocalCaptureAnalysisKind,
) -> (bool, serde_json::Value) {
    let result = server
        .handle(
            "local-capture-test",
            "analyze_capture",
            json!({
                "connection":"local-evidence", "observation_id":id, "analysis":analysis,
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .await;
    (result.is_error == Some(true), serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap())
}

fn manifest_digest(fixture: &LocalCaptureFixture) -> String {
    digest(&std::fs::read(fixture.capture_directory.join("manifest.json")).unwrap())
}

#[tokio::test]
async fn genuine_ready_originals_reach_mcp_with_exact_counts_folded_definitions_and_no_private_authority() {
    for name in
        ["native_fragment", "empty", "columns_unavailable", "separate_fragments", "single_fragment_with_definitions"]
    {
        let mut case = page_server_read_evidence_cases().into_iter().find(|case| case.name == name).unwrap();
        let SourceObservation::QueryHistory(history) = &mut case.source.observation else { panic!() };
        history.native_properties.insert("private-proof-canary".into(), "private-value-canary".into());
        let from = history.interval.from.clone();
        let until = history.interval.until.clone();
        if name == "native_fragment" {
            history.population_catalog.as_mut().unwrap().membership =
                culprit_model::workload::RuntimePopulationMembership::ObservedWindow {
                    from: culprit_model::UtcInstant::parse(&from).unwrap(),
                    until: culprit_model::UtcInstant::parse(&until).unwrap(),
                };
        }
        let membership = history.population_catalog.as_ref().map(|catalog| catalog.membership.clone());
        let mut fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete, "{name}");
        drop(fixture.outbox.take());
        let native_calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, native_calls.clone());
        let (error, result) =
            culprit_model::i18n::scope_async("fr", call(&server, &fixture.manifest.capture.observation_id)).await;
        assert!(!error, "{name}: {result}");
        let view = &result["page_server_reads"];
        assert_eq!(
            view["title"],
            culprit_model::i18n::scope("en", || culprit_model::t!("view.page_server_reads.title"))
        );
        let rows =
            fixture.manifest.files.iter().find(|file| file.stream == TelemetryStream::QueryRuntime).unwrap().rows;
        assert_eq!(view["selected_rows"], rows, "{name}");
        assert_eq!(view["observed_rows"], rows);
        assert_eq!(view["read_complete"], true);
        assert_eq!(view["reference_integrity_complete"], true);
        assert_eq!(view["references_complete"], fixture.manifest.references.complete);
        assert_eq!(result["native_history_window"], json!({"from":from,"until":until}));
        assert_eq!(result["runtime_population_membership"], json!(membership));
        assert_eq!(result["collected_from"], fixture.manifest.started_at);
        assert_eq!(result["collected_until"], fixture.manifest.finished_at.as_deref().unwrap());
        assert_eq!(result["local_verification_bytes"], fixture.original_bytes());
        assert_eq!(native_calls.load(Ordering::SeqCst), 0);
        if name == "native_fragment" {
            assert_eq!(view["entries"][0]["executions"], "9007199254740993");
            assert_eq!(view["entries"][0]["informational"], true);
            assert_eq!(view["partial"], true, "semantic gaps remain distinct from a fully read body");
            assert!(view["entries"][0]["sql_preview"].is_null());
        }
        if name == "empty" {
            assert_eq!(view["entries_presented"], 0);
        }
        if name == "single_fragment_with_definitions" {
            // The original capture supplies this definition; global namespace qualification stays independent.
            assert_eq!(view["entries"][0]["statement_binding"], "captured");
            assert!(view["entries"][0]["sql_preview"].as_str().unwrap().chars().count() <= 512);
        }
        let text = result.to_string();
        for private in [
            "private-proof-canary",
            "private-value-canary",
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "fixture.invalid",
        ] {
            assert!(!text.contains(private), "{name}: {private}");
        }
        assert!(text.len() <= 64 * 1024);
        let (error, repeat) = call(&server, &fixture.manifest.capture.observation_id).await;
        assert!(!error);
        assert_eq!(result, repeat, "immutable original positions yield stable references");
    }
}

#[tokio::test]
async fn corrupted_originals_never_fall_back_to_cached_reports_or_open_a_native_source() {
    let case = page_server_read_evidence_cases().remove(0);
    let mut fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
    let body = fixture.manifest.files.iter().find(|file| file.stream == TelemetryStream::QueryRuntime).unwrap();
    let path = fixture.capture_directory.join(&body.file);
    let original = std::fs::read_to_string(&path).unwrap();
    let forged = original.replace("9007199254740993", "9007199254740994");
    assert_ne!(original, forged);
    assert_eq!(original.len(), forged.len());
    drop(fixture.outbox.take());
    let native_calls = Arc::new(AtomicUsize::new(0));
    let server = server(&fixture, native_calls.clone());
    let id = &fixture.manifest.capture.observation_id;
    let (error, control) = call(&server, id).await;
    assert!(!error && control["page_server_reads"].is_object(), "{control}");
    std::fs::write(path, forged).unwrap();
    let (error, result) = call(&server, id).await;
    assert!(error);
    assert!(result.get("page_server_reads").is_none());
    assert_eq!(native_calls.load(Ordering::SeqCst), 0);
}

fn clerk_originals(groups: usize, state: SourceState) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use culprit_workspace::fixture_admission::cases::MemoryClerkCase;
    use culprit_workspace::fixture_admission::recorded::memory_clerk_evidence;
    let (mut source, mut originals) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let unrelated = originals.pop().unwrap();
    let TelemetryRecord::Operational(original) = &originals[0] else { panic!() };
    let culprit_core::ObservationBody::CounterSet(template) = &original.body else { panic!() };
    let mut rows = (0..groups)
        .map(|node| {
            let mut set = template.as_ref().clone();
            set.identity.qualifiers.insert("memory_node_id".into(), node.to_string());
            set.properties.insert("memory_node_id".into(), node.to_string());
            TelemetryRecord::Operational(
                culprit_core::Observation::from_counters(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id, set)
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    rows.push(unrelated);
    let CollectionTarget::Shared(member) = &mut source.target else { panic!() };
    member.native = NativeIdentity::new("private-member-canary");
    let member = member.clone();
    let SourcePartition::InstanceLocal { member: original, .. } = &mut source.partition else { panic!() };
    *original = Some(member);
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = rows.len() as u32;
    header.sources[0] = if state == SourceState::Unavailable {
        StateSourceCoverage::unavailable(
            culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed(
            culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
            groups as u32,
            state != SourceState::Partial,
        )
    };
    (source, rows)
}

fn section_cell(values: &serde_json::Value, key: &str) -> Option<serde_json::Value> {
    values["values"].as_array().unwrap().iter().find(|value| value["key"] == key).map(|value| value["cell"].clone())
}

#[tokio::test]
async fn one_local_tool_explains_real_shared_clerk_captures_with_exact_values_coverage_and_bounded_private_output() {
    use culprit_workspace::LocalCaptureAnalysisKind;
    for (groups, state) in [(2, SourceState::Collected), (7, SourceState::Partial), (0, SourceState::Unavailable)] {
        let (source, rows) = clerk_originals(groups, state);
        let native = source.snapshot_read_context().unwrap();
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = culprit_model::i18n::scope_async(
            "fr",
            analyze(
                &server,
                &fixture.manifest.capture.observation_id,
                LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                )),
            ),
        )
        .await;
        assert!(!error, "{value}");
        assert!(value.get("page_server_reads").is_none());
        let view = &value["memory_clerks"];
        assert_eq!(
            view["header"]["title"]["text"],
            culprit_model::i18n::scope("en", || culprit_model::t!("collected.memory_clerks.title"))
        );
        assert_eq!(view["header"]["sources"][0]["state"], json!(state));
        assert_eq!(value["historical_context"], true);
        assert_eq!(section_cell(&view["body"], "observed_from").unwrap()["at"], native.observed_from);
        assert_eq!(section_cell(&view["body"], "observed_until").unwrap()["at"], native.observed_until);
        assert_eq!(view["entries"], json!({"available":groups,"presented":groups.min(5)}));
        assert_eq!(view["body"]["entries"].as_array().unwrap().len(), groups.min(5));
        assert_eq!(value["collected_from"], fixture.manifest.started_at);
        assert_eq!(value["collected_until"], fixture.manifest.finished_at.as_deref().unwrap());
        assert_eq!(value["local_verification_bytes"], fixture.original_bytes());
        if groups > 0 {
            assert_eq!(view["header"]["observed_rows"], groups);
            let entry = &view["body"]["entries"][0];
            assert_eq!(section_cell(entry, "pages_kb").unwrap(), json!({"kind":"counter","value":"9007199254740993"}));
            assert_eq!(section_cell(entry, "awe_allocated_kb").unwrap(), json!({"kind":"counter","value":"0"}));
            assert_eq!(section_cell(entry, "shared_memory_reserved_kb").unwrap(), json!({"kind":"missing"}));
        } else {
            assert_eq!(view["header"]["status"], "unavailable");
            assert!(!view["header"]["unavailable_reasons"].as_array().unwrap().is_empty());
        }
        let text = value.to_string();
        for private in [
            "private-member-canary",
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "native-process-a",
            "independent-native-counters",
        ] {
            assert!(!text.contains(private), "{private}");
        }
        assert!(text.len() <= 64 * 1024);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (error, repeated) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
            )),
        )
        .await;
        assert!(!error);
        assert_eq!(repeated, value);
    }
}

#[tokio::test]
async fn selecting_the_wrong_local_family_never_returns_an_empty_success_or_constructs_a_provider() {
    let (source, rows) = clerk_originals(2, SourceState::Collected);
    let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
    drop(fixture.outbox.take());
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server(&fixture, calls.clone());
    let id = &fixture.manifest.capture.observation_id;
    let expected =
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
        ));
    let (error, control) = analyze(&server, id, expected).await;
    assert!(!error && control["memory_clerks"].is_object(), "{control}");
    let (error, value) = call(&server, id).await;
    assert!(error);
    assert!(value.get("page_server_reads").is_none());
    assert!(value.get("memory_clerks").is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

mod session_census;

mod instance_resources;

mod group_replication;

mod galera;

mod pool_settings;

mod managed_instance_resources;

#[tokio::test]
async fn temporal_table_configuration_uses_original_local_action_and_canonical_fields_without_a_provider() {
    use culprit_workspace::fixture_admission::cases::TableTemporalCase;
    use culprit_workspace::fixture_admission::recorded::table_temporal_evidence;
    for case in TableTemporalCase::ALL {
        let (source, records) = table_temporal_evidence(case);
        let mut fixture = LocalCaptureFixture::snapshot(source.clone(), records.clone()).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableTemporal),
        )
        .await;
        assert!(!error, "{case:?}: {value}");
        assert_eq!(value["historical_context"], true);
        let report = &value["table_temporal"];
        assert_eq!(report["native_rows"], records.len());
        assert_eq!(report["observed_rows"], records.len());
        assert_eq!(report["qualification"], culprit_model::t!("view.table_temporal.qualification"));
        if let Some(entry) = report["entries"].as_array().unwrap().first() {
            assert_eq!(entry["fields"].as_array().unwrap().len(), 6);
        }
        for private in [
            "manifest_sha256",
            "source_sha256",
            "observation_key",
            "native-machine",
            "native-member",
            "original.invalid",
        ] {
            assert!(!value.to_string().contains(private), "{private}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

mod query_wait_fragments;

mod runtime_fragments;

mod indexed_views;
mod pool_wait_counters;

mod incident_history;
