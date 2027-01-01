//! Shared store-agnostic `EvidenceReader` conformance suite executed against every analytical warehouse backend.

use culprit_core::evidence::CommittedRange;
use culprit_model::UtcInstant;
use culprit_model::coverage::{SkippedEntries, UnreadFiles, UnreadLog};
use culprit_native_collector::collector::analytical::encoding::BatchEncoder;
use culprit_protocol::{
    IncidentDatabaseSelector, PublishedResourceCursor, PublishedResourcePosition, PublishedResourceRequest,
    PublishedResourceWindow, TelemetryStream, WarehouseFleetRequest, derived_diagnosis::RankedAnswer,
};

use crate::capture_fixtures::Recovery;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::RowProjection;
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::analytical::indexes::ProjectionIndexWriter;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::analytical::publication;
use culprit_evidence::analytical::ranked_answers::AnalysisRules;
use culprit_evidence::analytical::test_support::Blobs;
use culprit_evidence::analytical::test_support::retained::Fault;
use culprit_evidence::delivery::recovery::{RangeProof, reopen};
use damaged::{assert_broken_originals_give_nothing, assert_changes_cost_only_themselves};
use serde_json::{Value, json};
use std::sync::Arc;

/// What an analysis tells, in the order of every list. The stores have to return their rows in the same one.
pub fn worst_first(output: &culprit_core::DerivedDiagnosis) -> Vec<Value> {
    let description = &output.description;
    let seen = [&description.observed_from, &description.observed_until].map(|at| UtcInstant::parse(at).unwrap());
    let findings = output.findings.iter().map(|finding| finding.ranked(&description.analysis_id, seen.clone()));
    let mut answers: Vec<_> = output.incidents.iter().map(|incident| incident.ranked()).chain(findings).collect();
    answers.sort_by(RankedAnswer::compare);
    let cases = answers.len();
    answers.iter().map(|answer| json!([answer.kind, answer.case_id, "complete", cases, true, true])).collect()
}

/// Four reads of the log of one server, as the collector makes them. The first one has a failure, the second one only an
/// entry whose time has no zone, the third one both, and the fourth one a failure behind entries that it skipped.
pub fn reads_of_a_log() -> [(CollectionDescription, Vec<TelemetryRecord>); 4] {
    use culprit_native_collector::collector_service::test_support::file_feed::{Fixture, line_at};
    let entry = |zone| line_at("53200", &format!("2026-11-28 02:00:00.000 {zone}"));
    let mut reads = [entry("UTC"), entry("CET"), entry("CET") + &entry("UTC"), entry("UTC")].map(|log| {
        let folder = Fixture::in_folder("*.json");
        std::fs::write(folder.path("log").join("server.json"), log).unwrap();
        folder.read().unwrap()
    });
    let SourceObservation::Snapshot { snapshot, .. } = &mut reads[3].0.observation else {
        panic!("it's no read of a log")
    };
    let [from, until] = ["2026-11-28T01:00:00Z", "2026-11-28T01:30:00Z"].map(|at| UtcInstant::parse(at).ok());
    let skipped = UnreadFiles { skipped: Some(SkippedEntries { from, until }), ..UnreadFiles::default() };
    snapshot.sources[0] = snapshot.sources[0].clone().with_unread_log(Some(UnreadLog::Files(skipped)));
    reads
}

/// Which of the reads of a log a store finds for each question about it, asked on a server that has these four.
pub async fn assert_a_log_is_found_by_what_it_lacks(reader: &EvidenceReader, reads: [&CommittedRange; 4]) {
    use PublishedResourceContent::{FoundFailures, LoggedFailures, MissingEntries};
    let manifest = reads[0].manifest();
    let mut asked = PublishedResourceQuery {
        selection: PublishedResourceRequest {
            as_of: "2030-01-01T00:00:00Z".into(),
            window: Some(PublishedResourceWindow {
                from: "2019-01-01T00:00:00Z".into(),
                until: "2030-01-01T00:00:00Z".into(),
            }),
            after: None,
            page_rows: 8,
        },
        recovery_store_id: reads[0].store_id().into(),
        database: IncidentDatabaseSelector::of(&manifest.source.target).unwrap(),
        servers: vec![],
        clock: PublishedResourceClock::Acquisition,
        content: LoggedFailures,
        rules: culprit_evidence::analytical::test_support::reader_rules(),
    };
    for (content, expected) in
        [(LoggedFailures, &[0, 1, 2, 3][..]), (FoundFailures, &[0, 2, 3]), (MissingEntries, &[1, 2, 3])]
    {
        asked.content = content;
        let page = reader.resource_candidates(&manifest.contract, &asked, EvidenceReadBudget::default()).await.unwrap();
        assert!(page.damaged.told().is_none(), "{content:?}");
        let mut found = Vec::new();
        for hint in &page.candidates {
            let place = reads.iter().position(|read| read.manifest().range_id == hint.position.range_id).unwrap();
            let read = hint.log.as_ref().unwrap();
            let missing = read.missing.clone().unwrap_or_default();
            let told = (read.failures, missing.without_zone, missing.skipped.is_some());
            assert_eq!(told, [(1, 0, false), (0, 1, false), (1, 1, false), (1, 0, true)][place]);
            found.push(place);
        }
        found.sort_unstable();
        assert_eq!(found, expected, "{content:?}");
    }
}

/// Which analyses a window's read opens first, asked on a server that has one published analysis. They hold the cases of
/// its answer view in the same order, and the database is found by the name that a person sees.
pub async fn assert_the_read_begins_with_the_worst(
    reader: &EvidenceReader,
    range: &CommittedRange,
    output: &culprit_core::DerivedDiagnosis,
) {
    let (contract, budget) = (&range.manifest().contract, EvidenceReadBudget::default());
    let as_of = String::from("2030-01-01T00:00:00Z");
    let database = range.manifest().source.target.database().unwrap();
    let made = &output.description;
    let rules = AnalysisRules { analyzer: made.analyzer.clone(), version: made.rules_version.clone() };
    let mut asked = PublishedResourceQuery {
        selection: PublishedResourceRequest {
            as_of: as_of.clone(),
            window: Some(PublishedResourceWindow { from: "2019-01-01T00:00:00Z".into(), until: as_of.clone() }),
            after: None,
            page_rows: 8,
        },
        recovery_store_id: range.store_id().into(),
        database: Some(IncidentDatabaseSelector::from_route(database).unwrap()),
        servers: vec![],
        clock: PublishedResourceClock::NativeWindowCandidates,
        content: PublishedResourceContent::DerivedDiagnosis,
        rules: rules.clone(),
    };
    let page = reader.window_analyses(contract, &asked, budget).await.unwrap();
    let told: Vec<_> = worst_first(output).iter().map(|row| json!([row[0], row[1]])).collect();
    let cases = u32::try_from(told.len()).unwrap();
    assert_eq!(page.counted, CountedWindow { cases, analyses: 1, own: 1, unread: 0 });
    let [listed] = page.listed.as_slice() else { panic!("one analysis: {:?}", page.listed) };
    assert_eq!((listed.range_id.as_str(), listed.cases_until, page.has_more), (range.range_id(), cases, false));
    let held: Vec<_> = listed.cases.iter().map(|case| json!([case.kind, case.case_id])).collect();
    assert_eq!(held, told);
    asked.selection.after = Some(PublishedResourceCursor {
        selection_key: asked.key(contract).unwrap(),
        position: PublishedResourcePosition {
            resource_id: range.range_id().into(),
            source_id: range.range_id().into(),
            range_id: range.range_id().into(),
        },
    });
    let next = reader.window_analyses(contract, &asked, budget).await.unwrap();
    assert!(next.listed.is_empty() && !next.has_more, "nothing follows the last one");

    // The same analysis, if it is about the server of the database that somebody asks for.
    let elsewhere = IncidentDatabaseSelector::from_key(&"0".repeat(64)).unwrap();
    asked.selection.after = None;
    asked.servers.extend(asked.database.replace(elsewhere));
    let of_the_server = reader.window_analyses(contract, &asked, budget).await.unwrap();
    assert_eq!(of_the_server.counted, CountedWindow { own: 0, ..page.counted });
    assert_eq!(of_the_server.listed, page.listed);
    asked.servers.clear();
    let nobody = reader.window_analyses(contract, &asked, budget).await.unwrap();
    assert!(nobody.listed.is_empty(), "{:?}", nobody.listed);

    let display = &output.description.display;
    let alias = &display.connection_alias;
    let mut names = vec![(None, 1), (Some(alias.clone()), 1), (Some(format!("{alias}?")), 0)];
    names.extend(display.database_name.clone().map(|database| (Some(database), 1)));
    for (name, found) in names {
        let asked = FleetResourceQuery {
            selection: WarehouseFleetRequest { as_of: as_of.clone(), ..Default::default() },
            recovery_store_id: range.store_id().into(),
            content: PublishedResourceContent::All,
            name: name.clone(),
            rules: rules.clone(),
        };
        let page = reader.fleet_candidates(contract, &asked, budget).await.unwrap();
        assert_eq!(page.candidates.len(), found, "{name:?}");
    }
}

/// A statement that answers with the columns of this table can't give one of their names a second meaning. The store would
/// answer with that one, and then every answer is refused, because the column has another type.
pub fn assert_no_alias_hides_a_column(text: &str, aliases: &[&str], table: &dyn RowProjection) {
    let columns = table.columns().iter().map(|column| column.name.as_str());
    let hidden = columns.filter(|column| aliases.contains(column)).collect::<Vec<_>>();
    assert!(hidden.is_empty(), "{hidden:?} mean something else in: {text}");
}
/// The name that a text begins or ends with.
pub fn name_at_the_start(text: &str) -> &str {
    text.split(|letter: char| !letter.is_alphanumeric() && letter != '_').next().unwrap_or_default()
}
pub fn name_at_the_end(text: &str) -> &str {
    text.rsplit(|letter: char| !letter.is_alphanumeric() && letter != '_').next().unwrap_or_default()
}

pub trait StoreMockReplies: Send + Sync {
    fn push(&self, publication: Vec<Value>, pages: Vec<Vec<Vec<Value>>>);
}

pub trait StoreEvidenceHarness: Send + Sync + 'static {
    const DESTINATION: &'static str;
    const CAPTURE_BUDGET_BYTES: u64;
    fn new_catalog() -> Arc<dyn ProjectionCatalog>;
    fn returned(schema: &dyn RowProjection, encoded: &Value) -> Vec<Value>;
    fn timestamp_wire(rfc3339: &str) -> Value;
    fn new_reader(indexes: Arc<ProjectionIndexes>) -> (Box<dyn StoreMockReplies>, EvidenceReader);
}

#[derive(Clone)]
pub struct CatalogView(Arc<dyn ProjectionCatalog>);

impl CatalogView {
    pub fn new_for<H: StoreEvidenceHarness>() -> Self {
        Self(H::new_catalog())
    }

    pub fn digest(&self) -> &str {
        self.0.digest()
    }

    pub fn get(&self, stream: TelemetryStream) -> culprit_model::Result<&dyn RowProjection> {
        self.0.schema(stream)
    }

    pub fn publication(&self) -> &dyn RowProjection {
        self.0.publication()
    }

    pub fn inner(&self) -> &Arc<dyn ProjectionCatalog> {
        &self.0
    }
}

pub struct ConformanceFixture {
    pub catalog: CatalogView,
    pub recovery: Arc<Recovery>,
    pub range: CommittedRange,
    pub rows: Vec<Vec<Value>>,
    /// The row of completion that the archive serves. A test may change it.
    pub publication: Vec<Value>,
    written_publication: Vec<Value>,
    reader: EvidenceReader,
    replies: Box<dyn StoreMockReplies>,
}

pub type Fixture = ConformanceFixture;

impl ConformanceFixture {
    pub async fn new<H: StoreEvidenceHarness>(source: CollectionDescription, records: Vec<TelemetryRecord>) -> Self {
        let catalog = CatalogView::new_for::<H>();
        let recovery = Recovery::capture(H::DESTINATION, catalog.digest(), source, records, H::CAPTURE_BUDGET_BYTES);
        Self::from_recovery::<H>(catalog, Arc::new(recovery)).await
    }

    pub async fn from_recovery<H: StoreEvidenceHarness>(catalog: CatalogView, recovery: Arc<Recovery>) -> Self {
        let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
        let indexes = Arc::new(ProjectionIndexWriter::new(Arc::new(Blobs::default())));
        let scratch = tempfile::tempdir().unwrap();
        let encoder = BatchEncoder::new(
            catalog.inner().clone(),
            recovery.clone(),
            scratch.path(),
            std::sync::Arc::new(culprit_core::evidence::NativePublication),
        )
        .unwrap();
        let mut rows = Vec::new();
        for batch in range.manifest().batches.iter().filter(|batch| batch.delivery_required) {
            let encoded = encoder.encode(&range, &batch.batch_id).await.unwrap();
            indexes.put(&encoded.index_key, &encoded.digests).await.unwrap();
            let schema = catalog.get(batch.stream).unwrap();
            for line in std::fs::read_to_string(encoded.path()).unwrap().lines() {
                rows.push(H::returned(schema, &serde_json::from_str(line).unwrap()));
            }
        }
        let pub_schema = catalog.publication();
        let input = publication::input(catalog.inner().as_ref(), &range).unwrap();
        let values = pub_schema.project(&input).unwrap();
        let encoded_pub: Value = serde_json::from_slice(&pub_schema.encode(&values).unwrap()).unwrap();
        let publication = H::returned(pub_schema, &encoded_pub);
        *recovery.fault.lock().unwrap() = Fault::Stall;
        let (replies, reader) = H::new_reader(indexes.reader());
        Self { catalog, recovery, range, rows, written_publication: publication.clone(), publication, reader, replies }
    }

    pub fn reader(&self) -> &EvidenceReader {
        &self.reader
    }

    pub fn replies(&self, pages: Vec<Vec<Vec<Value>>>) {
        self.replies.push(self.publication.clone(), pages);
    }

    pub fn rows_for(&self, family: EvidenceFamily) -> Vec<Vec<Value>> {
        let Some(batch) = self.range.manifest().batches.iter().find(|batch| batch.stream == family.stream()) else {
            return Vec::new();
        };
        let schema = self.catalog.get(batch.stream).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "BatchId").unwrap();
        self.rows.iter().filter(|row| row[column].as_str() == Some(batch.batch_id.as_str())).cloned().collect()
    }

    pub fn reply_families(&self, families: &[EvidenceFamily], page_rows: usize) {
        self.replies(
            families
                .iter()
                .flat_map(|family| self.rows_for(*family).chunks(page_rows).map(<[_]>::to_vec).collect::<Vec<_>>())
                .collect(),
        );
    }
}

impl damaged::Archive for ConformanceFixture {
    fn written(&self) -> damaged::Written<'_> {
        damaged::Written {
            range: &self.range,
            recovery: &self.recovery,
            catalog: self.catalog.inner().as_ref(),
            rows: &self.rows,
            completion: &self.written_publication,
        }
    }
    fn completion(&self) -> &[Value] {
        &self.publication
    }
    fn serve(&self, completion: &[Value], pages: Vec<Vec<Vec<Value>>>) {
        self.replies.push(completion.to_vec(), pages);
    }
    fn reader(&self) -> impl std::ops::Deref<Target = EvidenceReader> {
        &self.reader
    }
}

pub fn budget() -> EvidenceReadBudget {
    EvidenceReadBudget { timeout_ms: 1000, ..Default::default() }
}

pub mod backup_history;
pub mod blocking;
pub mod cache_entry_memory;
pub mod cleanup;
pub mod clickhouse_source;
pub mod collector_connections;
pub mod columnstore;
pub mod columnstore_rowgroups;
pub mod commit_pipeline;
pub mod compilation;
pub mod compilation_definitions;
pub mod compiler_admission;
pub mod completed_spills;
pub mod configured_log_rates;
pub mod connection_outcomes;
pub mod current_request_work;
pub mod damaged;
pub mod database_properties;
pub mod derived_outputs;
pub mod diagnostics;
pub mod file_io;
pub mod focused_memory;
pub mod full_text_populations;
pub mod galera;
pub mod group_replication;
pub mod hyperscale_log_components;
pub mod jobs;
pub mod maintenance_progress;
pub mod managed_instance_resources;
pub mod memory_clerks;
pub mod memory_feedback;
pub mod object_definitions;
pub mod output_blocking;
pub mod output_grant;
pub mod page_server_reads;
pub mod page_task_holders;
pub mod page_writers;
pub mod parameters;
pub mod performance_counters;
pub mod pool_settings;
pub mod pool_wait_counters;
pub mod readable_resource_history;
pub mod readable_secondary_recovery;
pub mod replication;
pub mod session_census;
pub mod settings_findings;
pub mod source_partitions;
pub mod statement_grants;
pub mod statement_outcomes;
pub mod storage;
pub mod suspect_pages;
pub mod table_full_text;
pub mod table_memory;
pub mod tempdb_metadata_memory;
pub mod transaction_metadata;
pub mod tuning;

macro_rules! analytical_store_conformance_tests {
    ($harness:ty) => {
        mod backup_history {
            #[tokio::test]
            async fn backup_metadata_preserves_native_profiles_exact_numbers_and_unavailable_empty_distinctions() {
                $crate::adapter_conformance::store_conformance::backup_history::backup_metadata_preserves_native_profiles_exact_numbers_and_unavailable_empty_distinctions::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_native_backup_scope_or_exact_lsn_cannot_reuse_an_original_receipt() {
                $crate::adapter_conformance::store_conformance::backup_history::altered_native_backup_scope_or_exact_lsn_cannot_reuse_an_original_receipt::<$harness>().await;
            }
        }
        mod blocking {
            #[tokio::test]
            async fn retained_lock_closures_replay_every_native_role_and_original_boundary_without_opening_private_payloads() {
                $crate::adapter_conformance::store_conformance::blocking::retained_lock_closures_replay_every_native_role_and_original_boundary_without_opening_private_payloads::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_native_participants_preserve_the_exact_header_and_never_become_an_empty_complete_chain() {
                $crate::adapter_conformance::store_conformance::blocking::missing_native_participants_preserve_the_exact_header_and_never_become_an_empty_complete_chain::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_request_owner_generation_statement_or_exact_counter_fails_the_original_activity_receipt() {
                $crate::adapter_conformance::store_conformance::blocking::changed_request_owner_generation_statement_or_exact_counter_fails_the_original_activity_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_public_focus_binding_closure_or_process_scope_is_not_accepted_as_the_original_capture() {
                $crate::adapter_conformance::store_conformance::blocking::changed_public_focus_binding_closure_or_process_scope_is_not_accepted_as_the_original_capture::<$harness>().await;
            }
            #[tokio::test]
            async fn original_schema_resource_transaction_and_wait_pointer_cannot_be_changed_by_a_published_projection() {
                $crate::adapter_conformance::store_conformance::blocking::original_schema_resource_transaction_and_wait_pointer_cannot_be_changed_by_a_published_projection::<$harness>().await;
            }
            #[tokio::test]
            async fn selected_metadata_ticket_cohorts_keep_candidates_and_native_limits_through_the_same_canonical_activity_stream() {
                $crate::adapter_conformance::store_conformance::blocking::selected_metadata_ticket_cohorts_keep_candidates_and_native_limits_through_the_same_canonical_activity_stream::<$harness>().await;
            }
            #[tokio::test]
            async fn ticket_requesting_event_pointer_generation_or_transaction_change_cannot_bypass_the_original_receipt() {
                $crate::adapter_conformance::store_conformance::blocking::ticket_requesting_event_pointer_generation_or_transaction_change_cannot_bypass_the_original_receipt::<$harness>().await;
            }
        }
        mod cache_entry_memory {
            #[tokio::test]
            async fn selected_cache_objects_round_trip_once_with_exact_statements_counts_unknowns_and_coverage() {
                $crate::adapter_conformance::store_conformance::cache_entry_memory::selected_cache_objects_round_trip_once_with_exact_statements_counts_unknowns_and_coverage::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_native_entry_membership_counts_scope_or_indexed_sql_fail_proof_before_recovery() {
                $crate::adapter_conformance::store_conformance::cache_entry_memory::altered_native_entry_membership_counts_scope_or_indexed_sql_fail_proof_before_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn eight_long_indexed_statements_hydrate_as_one_authenticated_whole_cache_object() {
                $crate::adapter_conformance::store_conformance::cache_entry_memory::eight_long_indexed_statements_hydrate_as_one_authenticated_whole_cache_object::<$harness>().await;
            }
        }
        mod cleanup {
            #[tokio::test]
            async fn cleanup_points_preserve_exact_native_fields_scope_horizon_coverage_and_source_failures() {
                $crate::adapter_conformance::store_conformance::cleanup::cleanup_points_preserve_exact_native_fields_scope_horizon_coverage_and_source_failures::<$harness>().await;
            }
            #[tokio::test]
            async fn native_counter_clock_generation_or_horizon_changes_fail_the_original_cleanup_receipt() {
                $crate::adapter_conformance::store_conformance::cleanup::native_counter_clock_generation_or_horizon_changes_fail_the_original_cleanup_receipt::<$harness>().await;
            }
        }
        mod clickhouse_source {
            #[tokio::test]
            async fn clickhouse_query_and_view_incidents_and_the_redacted_family_survive_publication() {
                $crate::adapter_conformance::store_conformance::clickhouse_source::clickhouse_query_and_view_incidents_and_the_redacted_family_survive_publication::<$harness>().await;
            }
        }
        mod collector_connections {
            #[tokio::test]
            async fn configured_connection_history_keeps_original_failure_unknown_and_settlement_through_normal_readback() {
                $crate::adapter_conformance::store_conformance::collector_connections::configured_connection_history_keeps_original_failure_unknown_and_settlement_through_normal_readback::<$harness>().await;
            }
        }
        mod columnstore {
            #[tokio::test]
            async fn columnstore_configuration_replays_exact_native_ids_minutes_zero_and_unavailable_states() {
                $crate::adapter_conformance::store_conformance::columnstore::columnstore_configuration_replays_exact_native_ids_minutes_zero_and_unavailable_states::<$harness>().await;
            }
        }
        mod columnstore_rowgroups {
            #[tokio::test]
            async fn selected_columnstore_rowgroups_replay_original_scopes_limits_nulls_and_exact_native_bytes() {
                $crate::adapter_conformance::store_conformance::columnstore_rowgroups::selected_columnstore_rowgroups_replay_original_scopes_limits_nulls_and_exact_native_bytes::<$harness>().await;
            }
        }
        mod commit_pipeline {
            #[tokio::test]
            async fn commit_log_original_points_keep_native_scopes_roles_nulls_totals_and_independent_clocks() {
                $crate::adapter_conformance::store_conformance::commit_pipeline::commit_log_original_points_keep_native_scopes_roles_nulls_totals_and_independent_clocks::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_transaction_byte_or_native_clock_cannot_reuse_original_canonical_receipts() {
                $crate::adapter_conformance::store_conformance::commit_pipeline::changed_transaction_byte_or_native_clock_cannot_reuse_original_canonical_receipts::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_file_row_preserves_original_census_count_instead_of_an_empty_or_complete_allocation_verdict() {
                $crate::adapter_conformance::store_conformance::commit_pipeline::missing_file_row_preserves_original_census_count_instead_of_an_empty_or_complete_allocation_verdict::<$harness>().await;
            }
            #[tokio::test]
            async fn interval_counter_corpus_retains_exact_native_reset_scope_values_and_original_rows_in_both_store_codecs() {
                $crate::adapter_conformance::store_conformance::commit_pipeline::interval_counter_corpus_retains_exact_native_reset_scope_values_and_original_rows_in_both_store_codecs::<$harness>().await;
            }
        }
        mod compilation {
            #[tokio::test]
            async fn separate_compilation_reads_preserve_exact_counters_native_namespaces_and_receipts() {
                $crate::adapter_conformance::store_conformance::compilation::separate_compilation_reads_preserve_exact_counters_native_namespaces_and_receipts::<$harness>().await;
            }
            #[tokio::test]
            async fn compilation_policy_requires_complete_authenticated_sql_and_rejects_changed_payload_proof() {
                $crate::adapter_conformance::store_conformance::compilation::compilation_policy_requires_complete_authenticated_sql_and_rejects_changed_payload_proof::<$harness>().await;
            }
        }
        mod compilation_definitions {
            #[tokio::test]
            async fn compiler_and_original_definition_corpora_preserve_each_source_native_row_and_exact_receipt() {
                $crate::adapter_conformance::store_conformance::compilation_definitions::compiler_and_original_definition_corpora_preserve_each_source_native_row_and_exact_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_definition_incarnation_origin_or_sql_cannot_borrow_the_original_projection_receipt() {
                $crate::adapter_conformance::store_conformance::compilation_definitions::changed_definition_incarnation_origin_or_sql_cannot_borrow_the_original_projection_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_original_definition_preserves_the_selected_manifest_count_and_explicit_read_gap() {
                $crate::adapter_conformance::store_conformance::compilation_definitions::missing_original_definition_preserves_the_selected_manifest_count_and_explicit_read_gap::<$harness>().await;
            }
        }
        mod compiler_admission {
            #[tokio::test]
            async fn compiler_admission_round_trip_preserves_the_exact_waiter_and_independent_gateway_roster() {
                $crate::adapter_conformance::store_conformance::compiler_admission::compiler_admission_round_trip_preserves_the_exact_waiter_and_independent_gateway_roster::<$harness>().await;
            }
            #[tokio::test]
            async fn a_missing_waiter_or_gateway_keeps_the_original_roster_and_an_explicit_read_gap() {
                $crate::adapter_conformance::store_conformance::compiler_admission::a_missing_waiter_or_gateway_keeps_the_original_roster_and_an_explicit_read_gap::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_focus_request_generation_gateway_identity_or_counter_fails_before_recovery_opens() {
                $crate::adapter_conformance::store_conformance::compiler_admission::changed_focus_request_generation_gateway_identity_or_counter_fails_before_recovery_opens::<$harness>().await;
            }
        }
        mod completed_spills {
            #[tokio::test]
            async fn completed_spill_and_definition_rows_keep_original_proofs_without_implicit_recovery() {
                $crate::adapter_conformance::store_conformance::completed_spills::completed_spill_and_definition_rows_keep_original_proofs_without_implicit_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn changing_completed_spill_totals_or_native_incarnation_fails_the_original_projection_receipt() {
                $crate::adapter_conformance::store_conformance::completed_spills::changing_completed_spill_totals_or_native_incarnation_fails_the_original_projection_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn a_missing_native_spill_row_remains_a_gap_with_the_original_population_count() {
                $crate::adapter_conformance::store_conformance::completed_spills::a_missing_native_spill_row_remains_a_gap_with_the_original_population_count::<$harness>().await;
            }
        }
        mod configured_log_rates {
            #[tokio::test]
            async fn configured_rates_original_headers_and_unrelated_sources_round_trip_without_recovery_reads() {
                $crate::adapter_conformance::store_conformance::configured_log_rates::configured_rates_original_headers_and_unrelated_sources_round_trip_without_recovery_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_configuration_keeps_original_count_and_scope_and_never_synthesizes_zero() {
                $crate::adapter_conformance::store_conformance::configured_log_rates::missing_configuration_keeps_original_count_and_scope_and_never_synthesizes_zero::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_configuration_rates_native_namespace_or_clock_fail_original_receipts_before_payload_recovery() {
                $crate::adapter_conformance::store_conformance::configured_log_rates::altered_configuration_rates_native_namespace_or_clock_fail_original_receipts_before_payload_recovery::<$harness>().await;
            }
        }
        mod connection_outcomes {
            #[tokio::test]
            async fn native_outcome_counts_clocks_scopes_layout_and_unrelated_source_rows_round_trip_without_object_reads() {
                $crate::adapter_conformance::store_conformance::connection_outcomes::native_outcome_counts_clocks_scopes_layout_and_unrelated_source_rows_round_trip_without_object_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_mapped_or_unrelated_rows_preserve_original_counts_as_archive_gaps() {
                $crate::adapter_conformance::store_conformance::connection_outcomes::missing_mapped_or_unrelated_rows_preserve_original_counts_as_archive_gaps::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_native_integer_reset_source_clock_scope_or_generation_fails_receipts_without_recovery() {
                $crate::adapter_conformance::store_conformance::connection_outcomes::altered_native_integer_reset_source_clock_scope_or_generation_fails_receipts_without_recovery::<$harness>().await;
            }
        }
        mod current_request_work {
            #[tokio::test]
            async fn exact_native_current_work_and_immutable_focus_round_trip_without_opening_payloads() {
                $crate::adapter_conformance::store_conformance::current_request_work::exact_native_current_work_and_immutable_focus_round_trip_without_opening_payloads::<$harness>().await;
            }
            #[tokio::test]
            async fn full_selected_sql_hydrates_once_but_a_missing_warehouse_point_is_not_resurrected() {
                $crate::adapter_conformance::store_conformance::current_request_work::full_selected_sql_hydrates_once_but_a_missing_warehouse_point_is_not_resurrected::<$harness>().await;
            }
            #[tokio::test]
            async fn actor_event_stage_parent_scope_and_exact_counter_tampering_fail_before_payload_recovery() {
                $crate::adapter_conformance::store_conformance::current_request_work::actor_event_stage_parent_scope_and_exact_counter_tampering_fail_before_payload_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_public_focus_membership_role_or_count_cannot_replace_the_authenticated_native_header() {
                $crate::adapter_conformance::store_conformance::current_request_work::changed_public_focus_membership_role_or_count_cannot_replace_the_authenticated_native_header::<$harness>().await;
            }
            #[tokio::test]
            async fn corrupt_truncated_or_late_failing_native_payloads_never_release_a_repaired_point() {
                $crate::adapter_conformance::store_conformance::current_request_work::corrupt_truncated_or_late_failing_native_payloads_never_release_a_repaired_point::<$harness>().await;
            }
            #[tokio::test]
            async fn postgres_copy_uses_the_same_operational_projection_recovery_and_gap_contract() {
                $crate::adapter_conformance::store_conformance::current_request_work::postgres_copy_uses_the_same_operational_projection_recovery_and_gap_contract::<$harness>().await;
            }
            #[tokio::test]
            async fn copy_native_kind_and_exact_counters_cannot_be_replaced_before_authenticated_recovery() {
                $crate::adapter_conformance::store_conformance::current_request_work::copy_native_kind_and_exact_counters_cannot_be_replaced_before_authenticated_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn what_a_published_read_asked_is_authenticated_even_without_a_retained_native_body() {
                $crate::adapter_conformance::store_conformance::current_request_work::what_a_published_read_asked_is_authenticated_even_without_a_retained_native_body::<$harness>().await;
            }
            #[tokio::test]
            async fn mssql_current_request_and_cache_generation_share_the_canonical_reader_without_public_repair() {
                $crate::adapter_conformance::store_conformance::current_request_work::mssql_current_request_and_cache_generation_share_the_canonical_reader_without_public_repair::<$harness>().await;
            }
            #[tokio::test]
            async fn current_execution_profile_uses_same_canonical_eof_reader_and_preserves_unknowns_without_public_authority() {
                $crate::adapter_conformance::store_conformance::current_request_work::current_execution_profile_uses_same_canonical_eof_reader_and_preserves_unknowns_without_public_authority::<$harness>().await;
            }
            #[tokio::test]
            async fn public_profile_counter_plan_or_focus_tamper_never_passes_and_never_replaces_the_originals() {
                $crate::adapter_conformance::store_conformance::current_request_work::public_profile_counter_plan_or_focus_tamper_never_passes_and_never_replaces_the_originals::<$harness>().await;
            }
            #[tokio::test]
            async fn clickhouse_process_work_keeps_its_original_request_and_exact_counters() {
                $crate::adapter_conformance::store_conformance::current_request_work::clickhouse_process_work_keeps_its_original_request_and_exact_counters::<$harness>().await;
            }
        }
        mod database_properties {
            #[tokio::test]
            async fn genuine_collected_sealed_published_property_points_retain_all_original_fields_and_source_outcomes() {
                $crate::adapter_conformance::store_conformance::database_properties::genuine_collected_sealed_published_property_points_retain_all_original_fields_and_source_outcomes::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_property_body_preserves_original_native_count_without_recovery_hydration() {
                $crate::adapter_conformance::store_conformance::database_properties::missing_property_body_preserves_original_native_count_without_recovery_hydration::<$harness>().await;
            }
            #[tokio::test]
            async fn native_code_clock_database_flag_and_null_projection_tampering_never_borrow_original_receipts() {
                $crate::adapter_conformance::store_conformance::database_properties::native_code_clock_database_flag_and_null_projection_tampering_never_borrow_original_receipts::<$harness>().await;
            }
        }
        mod derived_outputs {
            #[tokio::test]
            async fn all_materialized_gold_outputs_reuse_original_projection_proofs_with_partial_and_shared_inputs() {
                $crate::adapter_conformance::store_conformance::derived_outputs::all_materialized_gold_outputs_reuse_original_projection_proofs_with_partial_and_shared_inputs::<$harness>().await;
            }
            #[tokio::test]
            async fn absent_finding_or_change_rows_remain_missing_and_changed_details_or_clocks_cannot_verify() {
                $crate::adapter_conformance::store_conformance::derived_outputs::absent_finding_or_change_rows_remain_missing_and_changed_details_or_clocks_cannot_verify::<$harness>().await;
            }
            #[tokio::test]
            async fn declared_empty_gold_families_preserve_unavailable_output_coverage_and_do_not_query_dummy_rows() {
                $crate::adapter_conformance::store_conformance::derived_outputs::declared_empty_gold_families_preserve_unavailable_output_coverage_and_do_not_query_dummy_rows::<$harness>().await;
            }
        }
        mod diagnostics {
            #[tokio::test]
            async fn diagnostic_revisions_keep_private_targets_out_of_warehouse_rows_and_restore_exact_originals() {
                $crate::adapter_conformance::store_conformance::diagnostics::diagnostic_revisions_keep_private_targets_out_of_warehouse_rows_and_restore_exact_originals::<$harness>().await;
            }
            #[tokio::test]
            async fn shared_investigation_provenance_stays_private_and_requires_explicit_native_recovery() {
                $crate::adapter_conformance::store_conformance::diagnostics::shared_investigation_provenance_stays_private_and_requires_explicit_native_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn selected_incident_revisions_survive_recovery_even_when_resolved_episodes_leave_working_set() {
                $crate::adapter_conformance::store_conformance::diagnostics::selected_incident_revisions_survive_recovery_even_when_resolved_episodes_leave_working_set::<$harness>().await;
            }
            #[tokio::test]
            async fn a_revision_is_read_from_its_row_alone_until_somebody_asks_for_its_original() {
                $crate::adapter_conformance::store_conformance::diagnostics::a_revision_is_read_from_its_row_alone_until_somebody_asks_for_its_original::<$harness>().await;
            }
            #[tokio::test]
            async fn automatic_query_compilation_answers_require_original_recovery_and_preserve_context() {
                $crate::adapter_conformance::store_conformance::diagnostics::automatic_query_compilation_answers_require_original_recovery_and_preserve_context::<$harness>().await;
            }
            #[tokio::test]
            async fn worker_point_requires_exact_original_recovery_and_preserves_shared_scope_native_unknowns_and_foreign_queries() {
                $crate::adapter_conformance::store_conformance::diagnostics::worker_point_requires_exact_original_recovery_and_preserves_shared_scope_native_unknowns_and_foreign_queries::<$harness>().await;
            }
        }
        mod file_io {
            #[tokio::test]
            async fn native_file_counters_catalog_gauges_accounting_and_source_visibility_round_trip_without_payload_reads() {
                $crate::adapter_conformance::store_conformance::file_io::native_file_counters_catalog_gauges_accounting_and_source_visibility_round_trip_without_payload_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn a_missing_file_row_remains_a_gap_without_rewriting_native_counts_or_substituting_zero() {
                $crate::adapter_conformance::store_conformance::file_io::a_missing_file_row_remains_a_gap_without_rewriting_native_counts_or_substituting_zero::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_queue_gauges_native_scope_or_read_counts_fail_receipts_before_recovery_can_replace_them() {
                $crate::adapter_conformance::store_conformance::file_io::altered_queue_gauges_native_scope_or_read_counts_fail_receipts_before_recovery_can_replace_them::<$harness>().await;
            }
        }
        mod focused_memory {
            #[tokio::test]
            async fn focused_grant_round_trip_keeps_exact_original_context_and_publication_omits_private_owners() {
                $crate::adapter_conformance::store_conformance::focused_memory::focused_grant_round_trip_keeps_exact_original_context_and_publication_omits_private_owners::<$harness>().await;
            }
            #[tokio::test]
            async fn another_valid_focus_key_cannot_replace_the_original_grant_receipt_even_with_recovery_enabled() {
                $crate::adapter_conformance::store_conformance::focused_memory::another_valid_focus_key_cannot_replace_the_original_grant_receipt_even_with_recovery_enabled::<$harness>().await;
            }
            #[tokio::test]
            async fn an_omitted_original_or_peer_preserves_the_frozen_roster_and_explicit_read_gap() {
                $crate::adapter_conformance::store_conformance::focused_memory::an_omitted_original_or_peer_preserves_the_frozen_roster_and_explicit_read_gap::<$harness>().await;
            }
            #[tokio::test]
            async fn peer_identity_resource_queue_and_request_proof_cannot_be_substituted_before_hydration() {
                $crate::adapter_conformance::store_conformance::focused_memory::peer_identity_resource_queue_and_request_proof_cannot_be_substituted_before_hydration::<$harness>().await;
            }
        }
        mod full_text_populations {
            #[tokio::test]
            async fn selected_full_text_populations_preserve_original_target_scope_native_states_nulls_and_coverage() {
                $crate::adapter_conformance::store_conformance::full_text_populations::selected_full_text_populations_preserve_original_target_scope_native_states_nulls_and_coverage::<$harness>().await;
            }
            #[tokio::test]
            async fn a_changed_native_runtime_status_cannot_borrow_the_original_population_row_receipt() {
                $crate::adapter_conformance::store_conformance::full_text_populations::a_changed_native_runtime_status_cannot_borrow_the_original_population_row_receipt::<$harness>().await;
            }
        }
        mod galera {
            #[tokio::test]
            async fn galera_preserves_shared_original_and_independent_empty_partial_denied_native_sources() {
                $crate::adapter_conformance::store_conformance::galera::galera_preserves_shared_original_and_independent_empty_partial_denied_native_sources::<$harness>().await;
            }
        }
        mod group_replication {
            #[tokio::test]
            async fn group_replication_preserves_shared_original_and_independent_empty_partial_denied_native_sources() {
                $crate::adapter_conformance::store_conformance::group_replication::group_replication_preserves_shared_original_and_independent_empty_partial_denied_native_sources::<$harness>().await;
            }
        }
        mod hyperscale_log_components {
            #[tokio::test]
            async fn native_components_nulls_exact_values_and_original_coverage_round_trip_without_recovery() {
                $crate::adapter_conformance::store_conformance::hyperscale_log_components::native_components_nulls_exact_values_and_original_coverage_round_trip_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_native_component_retains_original_source_count_and_independent_warehouse_gap() {
                $crate::adapter_conformance::store_conformance::hyperscale_log_components::missing_native_component_retains_original_source_count_and_independent_warehouse_gap::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_role_guid_counter_or_native_report_clock_cannot_pass_original_receipts() {
                $crate::adapter_conformance::store_conformance::hyperscale_log_components::changed_role_guid_counter_or_native_report_clock_cannot_pass_original_receipts::<$harness>().await;
            }
        }
        mod jobs {
            #[tokio::test]
            async fn job_views_run_nulls_lifetime_counters_and_original_receipts_round_trip_without_sql_recovery() {
                $crate::adapter_conformance::store_conformance::jobs::job_views_run_nulls_lifetime_counters_and_original_receipts_round_trip_without_sql_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_job_rows_keep_original_header_counts_and_cannot_supply_complete_or_empty_history() {
                $crate::adapter_conformance::store_conformance::jobs::missing_job_rows_keep_original_header_counts_and_cannot_supply_complete_or_empty_history::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_native_outcome_clock_or_reported_label_is_rejected_before_any_recovery_access() {
                $crate::adapter_conformance::store_conformance::jobs::altered_native_outcome_clock_or_reported_label_is_rejected_before_any_recovery_access::<$harness>().await;
            }
            #[tokio::test]
            async fn agent_original_scope_native_nulls_and_partial_history_survive_missing_body_without_recovery() {
                $crate::adapter_conformance::store_conformance::jobs::agent_original_scope_native_nulls_and_partial_history_survive_missing_body_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn agent_job_guid_local_time_and_history_status_tamper_fail_before_recovery() {
                $crate::adapter_conformance::store_conformance::jobs::agent_job_guid_local_time_and_history_status_tamper_fail_before_recovery::<$harness>().await;
            }
        }
        mod maintenance_progress {
            mod non_index {
                #[tokio::test]
                async fn non_index_command_work_counter_and_original_request_tampering_fail_the_native_receipt() {
                    $crate::adapter_conformance::store_conformance::maintenance_progress::non_index::non_index_command_work_counter_and_original_request_tampering_fail_the_native_receipt::<$harness>().await;
                }
                #[tokio::test]
                async fn non_index_public_header_cannot_replace_original_count_focus_role_or_membership() {
                    $crate::adapter_conformance::store_conformance::maintenance_progress::non_index::non_index_public_header_cannot_replace_original_count_focus_role_or_membership::<$harness>().await;
                }
            }
            #[tokio::test]
            async fn native_maintenance_progress_preserves_original_actor_scope_role_phase_and_unknown_completion() {
                $crate::adapter_conformance::store_conformance::maintenance_progress::native_maintenance_progress_preserves_original_actor_scope_role_phase_and_unknown_completion::<$harness>().await;
            }
            #[tokio::test]
            async fn an_archive_gap_keeps_the_original_positive_progress_and_native_membership_immutable() {
                $crate::adapter_conformance::store_conformance::maintenance_progress::an_archive_gap_keeps_the_original_positive_progress_and_native_membership_immutable::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_actor_object_or_work_is_rejected_before_recovery_can_replace_original_evidence() {
                $crate::adapter_conformance::store_conformance::maintenance_progress::changed_actor_object_or_work_is_rejected_before_recovery_can_replace_original_evidence::<$harness>().await;
            }
        }
        mod managed_instance_resources {
            #[tokio::test]
            async fn mi_interval_projection_preserves_original_scope_wide_values_and_partial_or_unavailable_coverage() {
                $crate::adapter_conformance::store_conformance::managed_instance_resources::mi_interval_projection_preserves_original_scope_wide_values_and_partial_or_unavailable_coverage::<$harness>().await;
            }
        }
        mod memory_clerks {
            #[tokio::test]
            async fn original_clerk_groups_keep_exact_independent_allocations_scope_coverage_and_unrelated_rows() {
                $crate::adapter_conformance::store_conformance::memory_clerks::original_clerk_groups_keep_exact_independent_allocations_scope_coverage_and_unrelated_rows::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_clerk_bodies_keep_original_population_and_unrelated_source_without_recovery_open() {
                $crate::adapter_conformance::store_conformance::memory_clerks::missing_clerk_bodies_keep_original_population_and_unrelated_source_without_recovery_open::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_allocation_node_scope_reset_or_missing_details_cannot_borrow_original_receipts() {
                $crate::adapter_conformance::store_conformance::memory_clerks::changed_allocation_node_scope_reset_or_missing_details_cannot_borrow_original_receipts::<$harness>().await;
            }
        }
        mod memory_feedback {
            #[tokio::test]
            async fn retained_feedback_corpus_hydrates_exact_native_records_once_without_reinterpreting_visibility() {
                $crate::adapter_conformance::store_conformance::memory_feedback::retained_feedback_corpus_hydrates_exact_native_records_once_without_reinterpreting_visibility::<$harness>().await;
            }
            #[tokio::test]
            async fn feedback_recovery_cannot_replace_a_missing_warehouse_row_or_native_source_state() {
                $crate::adapter_conformance::store_conformance::memory_feedback::feedback_recovery_cannot_replace_a_missing_warehouse_row_or_native_source_state::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_retained_feedback_identity_version_or_native_payload_digest_fails_before_recovery_open() {
                $crate::adapter_conformance::store_conformance::memory_feedback::changed_retained_feedback_identity_version_or_native_payload_digest_fails_before_recovery_open::<$harness>().await;
            }
            #[tokio::test]
            async fn feedback_native_tail_must_verify_through_eof_before_any_record_is_returned() {
                $crate::adapter_conformance::store_conformance::memory_feedback::feedback_native_tail_must_verify_through_eof_before_any_record_is_returned::<$harness>().await;
            }
        }
        mod object_definitions {
            mod tvp_loops {
                #[tokio::test]
                async fn changed_tvp_proof_or_module_metadata_never_passes_and_a_native_payload_brings_the_original() {
                    $crate::adapter_conformance::store_conformance::object_definitions::tvp_loops::changed_tvp_proof_or_module_metadata_never_passes_and_a_native_payload_brings_the_original::<$harness>().await;
                }
                #[tokio::test]
                async fn a_missing_tvp_definition_stays_an_explicit_gap_without_native_fallback_or_coverage_rewrite() {
                    $crate::adapter_conformance::store_conformance::object_definitions::tvp_loops::a_missing_tvp_definition_stays_an_explicit_gap_without_native_fallback_or_coverage_rewrite::<$harness>().await;
                }
            }
            #[tokio::test]
            async fn native_object_definitions_preserve_identity_versions_payload_availability_and_source_visibility() {
                $crate::adapter_conformance::store_conformance::object_definitions::native_object_definitions_preserve_identity_versions_payload_availability_and_source_visibility::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_native_handles_module_metadata_fingerprints_versions_or_keys_fail_original_object_proof() {
                $crate::adapter_conformance::store_conformance::object_definitions::changed_native_handles_module_metadata_fingerprints_versions_or_keys_fail_original_object_proof::<$harness>().await;
            }
            #[tokio::test]
            async fn truncated_object_preview_requires_native_representation_without_rereading_payloads() {
                $crate::adapter_conformance::store_conformance::object_definitions::truncated_object_preview_requires_native_representation_without_rereading_payloads::<$harness>().await;
            }
            #[tokio::test]
            async fn explicit_recovery_hydrates_large_native_plans_from_one_exact_batch_without_changing_source_coverage() {
                $crate::adapter_conformance::store_conformance::object_definitions::explicit_recovery_hydrates_large_native_plans_from_one_exact_batch_without_changing_source_coverage::<$harness>().await;
            }
            #[tokio::test]
            async fn a_changed_native_definition_never_passes_and_recovery_brings_the_original() {
                $crate::adapter_conformance::store_conformance::object_definitions::a_changed_native_definition_never_passes_and_recovery_brings_the_original::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_warehouse_definition_rows_do_not_become_native_empty_or_complete_read() {
                $crate::adapter_conformance::store_conformance::object_definitions::missing_warehouse_definition_rows_do_not_become_native_empty_or_complete_read::<$harness>().await;
            }
        }
        mod output_blocking {
            #[tokio::test]
            async fn canonical_output_blocking_keeps_native_point_roster_generations_and_context_without_native_reopening() {
                $crate::adapter_conformance::store_conformance::output_blocking::canonical_output_blocking_keeps_native_point_roster_generations_and_context_without_native_reopening::<$harness>().await;
            }
        }
        mod output_grant {
            #[tokio::test]
            async fn original_output_grants_keep_the_same_native_namespace_caller_sql_null_and_partial_facts_through_canonical_proof_replay() {
                $crate::adapter_conformance::store_conformance::output_grant::original_output_grants_keep_the_same_native_namespace_caller_sql_null_and_partial_facts_through_canonical_proof_replay::<$harness>().await;
            }
        }
        mod page_server_reads {
            #[tokio::test]
            async fn page_server_runtime_fragments_keep_native_precision_scope_and_missing_values_without_recovery() {
                $crate::adapter_conformance::store_conformance::page_server_reads::page_server_runtime_fragments_keep_native_precision_scope_and_missing_values_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn page_server_body_native_population_clock_and_namespace_tampering_fail_original_receipts() {
                $crate::adapter_conformance::store_conformance::page_server_reads::page_server_body_native_population_clock_and_namespace_tampering_fail_original_receipts::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_remote_read_fragment_keeps_original_selected_count_and_explicit_gap() {
                $crate::adapter_conformance::store_conformance::page_server_reads::missing_remote_read_fragment_keeps_original_selected_count_and_explicit_gap::<$harness>().await;
            }
        }
        mod page_task_holders {
            #[tokio::test]
            async fn all_native_holder_points_keep_exact_receipts_unknowns_and_clocks_through_preview_and_recovery() {
                $crate::adapter_conformance::store_conformance::page_task_holders::all_native_holder_points_keep_exact_receipts_unknowns_and_clocks_through_preview_and_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_stored_body_is_an_independent_gap_and_recovery_never_fills_absent_membership() {
                $crate::adapter_conformance::store_conformance::page_task_holders::missing_stored_body_is_an_independent_gap_and_recovery_never_fills_absent_membership::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_native_task_request_pointer_clock_payload_or_source_proof_fails_before_recovery() {
                $crate::adapter_conformance::store_conformance::page_task_holders::altered_native_task_request_pointer_clock_payload_or_source_proof_fails_before_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_public_original_focus_role_or_native_count_cannot_replace_the_authenticated_header() {
                $crate::adapter_conformance::store_conformance::page_task_holders::changed_public_original_focus_role_or_native_count_cannot_replace_the_authenticated_header::<$harness>().await;
            }
            #[tokio::test]
            async fn insufficient_recovery_budget_and_corrupt_truncated_or_late_failing_bodies_never_release_a_holder_prefix() {
                $crate::adapter_conformance::store_conformance::page_task_holders::insufficient_recovery_budget_and_corrupt_truncated_or_late_failing_bodies_never_release_a_holder_prefix::<$harness>().await;
            }
        }
        mod page_writers {
            #[tokio::test]
            async fn page_writer_preview_withholds_relationships_until_the_exact_selected_native_body_is_hydrated() {
                $crate::adapter_conformance::store_conformance::page_writers::page_writer_preview_withholds_relationships_until_the_exact_selected_native_body_is_hydrated::<$harness>().await;
            }
            #[tokio::test]
            async fn recovery_cannot_fill_a_missing_writer_row_or_upgrade_the_original_native_scope() {
                $crate::adapter_conformance::store_conformance::page_writers::recovery_cannot_fill_a_missing_writer_row_or_upgrade_the_original_native_scope::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_writer_generation_parent_proof_or_focus_cannot_borrow_the_original_receipt() {
                $crate::adapter_conformance::store_conformance::page_writers::changed_writer_generation_parent_proof_or_focus_cannot_borrow_the_original_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn writer_native_tail_corruption_or_late_read_failure_never_releases_a_partial_relationship() {
                $crate::adapter_conformance::store_conformance::page_writers::writer_native_tail_corruption_or_late_read_failure_never_releases_a_partial_relationship::<$harness>().await;
            }
        }
        mod parameters {
            #[tokio::test]
            async fn original_scalar_corpus_replays_exact_source_facts_only_after_authenticated_native_hydration() {
                $crate::adapter_conformance::store_conformance::parameters::original_scalar_corpus_replays_exact_source_facts_only_after_authenticated_native_hydration::<$harness>().await;
            }
            #[tokio::test]
            async fn scalar_proof_receipts_reject_replaced_node_comparison_source_native_body_or_version_before_open() {
                $crate::adapter_conformance::store_conformance::parameters::scalar_proof_receipts_reject_replaced_node_comparison_source_native_body_or_version_before_open::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_membership_and_unverified_native_tail_never_return_a_scalar_proof() {
                $crate::adapter_conformance::store_conformance::parameters::missing_membership_and_unverified_native_tail_never_return_a_scalar_proof::<$harness>().await;
            }
        }
        mod performance_counters {
            #[tokio::test]
            async fn exact_shared_native_counter_inputs_keep_scope_instances_clocks_and_source_counts_without_hydration() {
                $crate::adapter_conformance::store_conformance::performance_counters::exact_shared_native_counter_inputs_keep_scope_instances_clocks_and_source_counts_without_hydration::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_counter_set_body_retains_original_native_coverage_and_an_unrelated_source() {
                $crate::adapter_conformance::store_conformance::performance_counters::missing_counter_set_body_retains_original_native_coverage_and_an_unrelated_source::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_value_native_type_instance_or_read_clock_cannot_borrow_original_counter_receipts() {
                $crate::adapter_conformance::store_conformance::performance_counters::changed_value_native_type_instance_or_read_clock_cannot_borrow_original_counter_receipts::<$harness>().await;
            }
            #[tokio::test]
            async fn selected_database_counters_restore_only_original_native_database_proof_without_publishing_or_hydrating_it() {
                $crate::adapter_conformance::store_conformance::performance_counters::selected_database_counters_restore_only_original_native_database_proof_without_publishing_or_hydrating_it::<$harness>().await;
            }
            #[tokio::test]
            async fn original_governor_sets_roundtrip_native_ids_nullable_context_and_exact_cumulative_values_without_hydration() {
                $crate::adapter_conformance::store_conformance::performance_counters::original_governor_sets_roundtrip_native_ids_nullable_context_and_exact_cumulative_values_without_hydration::<$harness>().await;
            }
            #[tokio::test]
            async fn original_common_inputs_and_real_buffer_base_roundtrip_without_recovery_or_reinterpretation() {
                $crate::adapter_conformance::store_conformance::performance_counters::original_common_inputs_and_real_buffer_base_roundtrip_without_recovery_or_reinterpretation::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_common_base_cannot_reinterpret_an_authenticated_original_fraction() {
                $crate::adapter_conformance::store_conformance::performance_counters::changed_common_base_cannot_reinterpret_an_authenticated_original_fraction::<$harness>().await;
            }
        }
        mod pool_settings {
            #[tokio::test]
            async fn original_pool_settings_use_shared_projection_nullable_values_and_native_membership_without_recovery_reads() {
                $crate::adapter_conformance::store_conformance::pool_settings::original_pool_settings_use_shared_projection_nullable_values_and_native_membership_without_recovery_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_pool_setting_projection_cannot_borrow_the_original_native_receipt_or_recovery_identity() {
                $crate::adapter_conformance::store_conformance::pool_settings::changed_pool_setting_projection_cannot_borrow_the_original_native_receipt_or_recovery_identity::<$harness>().await;
            }
        }
        mod pool_wait_counters {
            #[tokio::test]
            async fn pool_wait_current_authority_exact_integer_reset_and_partial_coverage_roundtrip_without_recovery() {
                $crate::adapter_conformance::store_conformance::pool_wait_counters::pool_wait_current_authority_exact_integer_reset_and_partial_coverage_roundtrip_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn edited_pool_wait_total_cannot_borrow_the_original_native_row_receipt() {
                $crate::adapter_conformance::store_conformance::pool_wait_counters::edited_pool_wait_total_cannot_borrow_the_original_native_row_receipt::<$harness>().await;
            }
        }
        mod readable_resource_history {
            #[tokio::test]
            async fn readable_member_same_clock_captures_keep_observation_ids_through_the_normal_publication_and_proof_reader() {
                $crate::adapter_conformance::store_conformance::readable_resource_history::readable_member_same_clock_captures_keep_observation_ids_through_the_normal_publication_and_proof_reader::<$harness>().await;
            }
        }
        mod readable_secondary_recovery {
            #[tokio::test]
            async fn readable_recovery_preserves_native_partiality_and_exact_private_context_while_rejecting_edited_public_rows() {
                $crate::adapter_conformance::store_conformance::readable_secondary_recovery::readable_recovery_preserves_native_partiality_and_exact_private_context_while_rejecting_edited_public_rows::<$harness>().await;
            }
        }
        mod replication {
            #[tokio::test]
            async fn all_native_replication_sources_keep_exact_rows_receipts_counts_and_coverage_without_raw_object_reads() {
                $crate::adapter_conformance::store_conformance::replication::all_native_replication_sources_keep_exact_rows_receipts_counts_and_coverage_without_raw_object_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_replication_rows_preserve_the_original_source_population_and_never_supply_empty_or_zero() {
                $crate::adapter_conformance::store_conformance::replication::missing_replication_rows_preserve_the_original_source_population_and_never_supply_empty_or_zero::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_native_counter_position_generation_scope_or_context_fails_proof_before_optional_recovery() {
                $crate::adapter_conformance::store_conformance::replication::changed_native_counter_position_generation_scope_or_context_fails_proof_before_optional_recovery::<$harness>().await;
            }
        }
        mod session_census {
            #[tokio::test]
            async fn collected_sealed_restarted_published_census_retains_native_session_request_relationships_and_exact_fields() {
                $crate::adapter_conformance::store_conformance::session_census::collected_sealed_restarted_published_census_retains_native_session_request_relationships_and_exact_fields::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_session_bodies_keep_original_mars_population_and_never_requery_or_hydrate() {
                $crate::adapter_conformance::store_conformance::session_census::missing_session_bodies_keep_original_mars_population_and_never_requery_or_hydrate::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_client_lifetimes_large_totals_nullable_fields_or_connection_id_cannot_borrow_native_receipts() {
                $crate::adapter_conformance::store_conformance::session_census::altered_client_lifetimes_large_totals_nullable_fields_or_connection_id_cannot_borrow_native_receipts::<$harness>().await;
            }
        }
        mod settings_findings {
            #[tokio::test]
            async fn ordinary_settings_keep_exact_values_scope_acquisition_and_empty_coverage_in_the_canonical_codec() {
                $crate::adapter_conformance::store_conformance::settings_findings::ordinary_settings_keep_exact_values_scope_acquisition_and_empty_coverage_in_the_canonical_codec::<$harness>().await;
            }
        }
        mod source_partitions {
            #[tokio::test]
            async fn actual_replica_members_epochs_roles_and_unknown_partial_points_round_trip_without_changing_the_database() {
                $crate::adapter_conformance::store_conformance::source_partitions::actual_replica_members_epochs_roles_and_unknown_partial_points_round_trip_without_changing_the_database::<$harness>().await;
            }
            #[tokio::test]
            async fn replicated_history_uses_the_same_native_rows_across_read_members_and_local_scope_tampering_fails_proof() {
                $crate::adapter_conformance::store_conformance::source_partitions::replicated_history_uses_the_same_native_rows_across_read_members_and_local_scope_tampering_fails_proof::<$harness>().await;
            }
            #[tokio::test]
            async fn readable_member_activity_and_all_cache_families_replay_separate_native_populations() {
                $crate::adapter_conformance::store_conformance::source_partitions::readable_member_activity_and_all_cache_families_replay_separate_native_populations::<$harness>().await;
            }
            #[tokio::test]
            async fn cdc_native_snapshot_status_progress_errors_and_gaps_round_trip_without_recovery() {
                $crate::adapter_conformance::store_conformance::source_partitions::cdc_native_snapshot_status_progress_errors_and_gaps_round_trip_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn change_feed_original_availability_progress_errors_and_partial_coverage_round_trip_without_recovery() {
                $crate::adapter_conformance::store_conformance::source_partitions::change_feed_original_availability_progress_errors_and_partial_coverage_round_trip_without_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_change_feed_task_or_table_group_cannot_borrow_the_original_native_receipt() {
                $crate::adapter_conformance::store_conformance::source_partitions::changed_change_feed_task_or_table_group_cannot_borrow_the_original_native_receipt::<$harness>().await;
            }
        }
        mod statement_grants {
            #[tokio::test]
            async fn original_cached_grant_entries_round_trip_with_exact_context_counts_payloads_and_source_coverage() {
                $crate::adapter_conformance::store_conformance::statement_grants::original_cached_grant_entries_round_trip_with_exact_context_counts_payloads_and_source_coverage::<$harness>().await;
            }
            #[tokio::test]
            async fn altered_grant_identity_counters_payload_source_and_scope_fail_the_original_proof_without_payload_reads() {
                $crate::adapter_conformance::store_conformance::statement_grants::altered_grant_identity_counters_payload_source_and_scope_fail_the_original_proof_without_payload_reads::<$harness>().await;
            }
            #[tokio::test]
            async fn a_complete_native_statement_beyond_the_utf8_preview_needs_explicit_bounded_recovery() {
                $crate::adapter_conformance::store_conformance::statement_grants::a_complete_native_statement_beyond_the_utf8_preview_needs_explicit_bounded_recovery::<$harness>().await;
            }
        }
        mod statement_outcomes {
            #[tokio::test]
            async fn exact_statement_outcomes_and_node_bindings_replay_without_payload_recovery() {
                $crate::adapter_conformance::store_conformance::statement_outcomes::exact_statement_outcomes_and_node_bindings_replay_without_payload_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn a_missing_outcome_point_preserves_original_count_and_unknown_values_even_with_recovery_enabled() {
                $crate::adapter_conformance::store_conformance::statement_outcomes::a_missing_outcome_point_preserves_original_count_and_unknown_values_even_with_recovery_enabled::<$harness>().await;
            }
            #[tokio::test]
            async fn schema_count_unit_clock_and_scope_tampering_cannot_change_the_original_outcome_receipt() {
                $crate::adapter_conformance::store_conformance::statement_outcomes::schema_count_unit_clock_and_scope_tampering_cannot_change_the_original_outcome_receipt::<$harness>().await;
            }
        }
        mod storage {
            #[tokio::test]
            async fn collected_sealed_restarted_published_storage_keeps_all_original_fields_and_exact_integer_strings() {
                $crate::adapter_conformance::store_conformance::storage::collected_sealed_restarted_published_storage_keeps_all_original_fields_and_exact_integer_strings::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_storage_bodies_keep_original_native_population_and_never_hydrate_from_recovery() {
                $crate::adapter_conformance::store_conformance::storage::missing_storage_bodies_keep_original_native_population_and_never_hydrate_from_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_integer_population_file_state_or_unit_cannot_borrow_original_receipts() {
                $crate::adapter_conformance::store_conformance::storage::changed_integer_population_file_state_or_unit_cannot_borrow_original_receipts::<$harness>().await;
            }
        }
        mod suspect_pages {
            #[tokio::test]
            async fn original_retained_history_counts_and_unavailable_states_survive_the_physical_codec() {
                $crate::adapter_conformance::store_conformance::suspect_pages::original_retained_history_counts_and_unavailable_states_survive_the_physical_codec::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_retained_count_or_current_native_id_cannot_reuse_an_original_receipt() {
                $crate::adapter_conformance::store_conformance::suspect_pages::changed_retained_count_or_current_native_id_cannot_reuse_an_original_receipt::<$harness>().await;
            }
        }
        mod table_full_text {
            #[tokio::test]
            async fn original_full_text_catalog_states_round_trip_without_recovery_or_current_metadata() {
                $crate::adapter_conformance::store_conformance::table_full_text::original_full_text_catalog_states_round_trip_without_recovery_or_current_metadata::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_enabled_flag_cannot_borrow_an_original_table_row_receipt() {
                $crate::adapter_conformance::store_conformance::table_full_text::changed_enabled_flag_cannot_borrow_an_original_table_row_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn a_changed_durability_pair_cannot_borrow_the_original_native_table_receipt() {
                $crate::adapter_conformance::store_conformance::table_full_text::a_changed_durability_pair_cannot_borrow_the_original_native_table_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_temporal_retention_cannot_borrow_the_original_table_receipt() {
                $crate::adapter_conformance::store_conformance::table_full_text::changed_temporal_retention_cannot_borrow_the_original_table_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_partition_compression_cannot_borrow_the_original_index_receipt() {
                $crate::adapter_conformance::store_conformance::table_full_text::changed_partition_compression_cannot_borrow_the_original_index_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_native_view_parent_kind_cannot_borrow_the_original_index_receipt() {
                $crate::adapter_conformance::store_conformance::table_full_text::changed_native_view_parent_kind_cannot_borrow_the_original_index_receipt::<$harness>().await;
            }
        }
        mod table_memory {
            #[tokio::test]
            async fn selected_table_memory_preserves_original_owner_bounds_nulls_and_partial_or_denied_coverage() {
                $crate::adapter_conformance::store_conformance::table_memory::selected_table_memory_preserves_original_owner_bounds_nulls_and_partial_or_denied_coverage::<$harness>().await;
            }
        }
        mod tempdb_metadata_memory {
            #[tokio::test]
            async fn native_feature_and_consumer_points_preserve_exact_scope_bytes_and_independent_partial_coverage() {
                $crate::adapter_conformance::store_conformance::tempdb_metadata_memory::native_feature_and_consumer_points_preserve_exact_scope_bytes_and_independent_partial_coverage::<$harness>().await;
            }
            #[tokio::test]
            async fn missing_feature_body_retains_original_population_and_present_consumer_without_implicit_recovery() {
                $crate::adapter_conformance::store_conformance::tempdb_metadata_memory::missing_feature_body_retains_original_population_and_present_consumer_without_implicit_recovery::<$harness>().await;
            }
            #[tokio::test]
            async fn rewritten_feature_bytes_scope_or_native_clock_cannot_borrow_the_original_publication_receipt() {
                $crate::adapter_conformance::store_conformance::tempdb_metadata_memory::rewritten_feature_bytes_scope_or_native_clock_cannot_borrow_the_original_publication_receipt::<$harness>().await;
            }
        }
        mod transaction_metadata {
            #[tokio::test]
            async fn original_transaction_metadata_uses_the_same_canonical_decoder_for_native_flags_resets_scope_sql_and_partial_or_empty_sources() {
                $crate::adapter_conformance::store_conformance::transaction_metadata::original_transaction_metadata_uses_the_same_canonical_decoder_for_native_flags_resets_scope_sql_and_partial_or_empty_sources::<$harness>().await;
            }
            #[tokio::test]
            async fn edited_cache_status_database_scope_or_native_xmin_cannot_borrow_the_original_point_receipt() {
                $crate::adapter_conformance::store_conformance::transaction_metadata::edited_cache_status_database_scope_or_native_xmin_cannot_borrow_the_original_point_receipt::<$harness>().await;
            }
            #[tokio::test]
            async fn retained_slru_pair_corpus_preserves_native_bigints_resets_independent_bounds_and_shared_fields() {
                $crate::adapter_conformance::store_conformance::transaction_metadata::retained_slru_pair_corpus_preserves_native_bigints_resets_independent_bounds_and_shared_fields::<$harness>().await;
            }
            #[tokio::test]
            async fn bounded_continuation_history_uses_the_same_canonical_native_body_decoder_and_keeps_both_answers() {
                $crate::adapter_conformance::store_conformance::transaction_metadata::bounded_continuation_history_uses_the_same_canonical_native_body_decoder_and_keeps_both_answers::<$harness>().await;
            }
        }
        mod tuning {
            #[tokio::test]
            async fn authenticated_tuning_readback_preserves_scope_counts_definitions_and_native_source_outcomes() {
                $crate::adapter_conformance::store_conformance::tuning::authenticated_tuning_readback_preserves_scope_counts_definitions_and_native_source_outcomes::<$harness>().await;
            }
            #[tokio::test]
            async fn changed_tuning_scopes_plan_ids_counts_keys_or_source_fail_the_original_warehouse_proof() {
                $crate::adapter_conformance::store_conformance::tuning::changed_tuning_scopes_plan_ids_counts_keys_or_source_fail_the_original_warehouse_proof::<$harness>().await;
            }
            #[tokio::test]
            async fn tuning_previews_stay_gaps_until_bounded_recovery_restores_the_exact_whole_batch() {
                $crate::adapter_conformance::store_conformance::tuning::tuning_previews_stay_gaps_until_bounded_recovery_restores_the_exact_whole_batch::<$harness>().await;
            }
        }
    };
}

pub(super) use analytical_store_conformance_tests;
