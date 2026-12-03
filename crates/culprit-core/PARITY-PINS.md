# Whole-output parity pins

The expected SHA-256 values bind complete saved-path outputs. To audit them, use a scratch checkout of `31c78a69e`, before the old comparisons were removed. The test bodies listed below establish the original inputs and both sides of each comparison. Enable the normal Core features and keep the default English locale. At each listed comparison, print the saved bytes or print `crate::telemetry::digest(&bytes)` on the saved bytes. Run `cargo test --locked -p culprit-core --lib <test> -- --nocapture --test-threads=1`. The hex digest is lowercase. Hash the compact JSON bytes with no appended newline.

| Test in the saved baseline | Bytes to capture from the saved side | Order |
|---|---|---|
| `model/server.rs::scoped_platform_label_matches_saved_for_each_engine` | `serde_json::to_vec(&serde_json::to_value(&saved).unwrap()).unwrap()` after the old setter | Built-in roster presentation order, then Azure Database, Amazon RDS and `None` for each owner |
| `blocking/activity.rs::scoped_activity_uses_admitted_wait_wording_for_a_qualified_instance` | `serde_json::to_vec(&saved).unwrap()` from `analyze_activity` | One frame |
| `redact/mod.rs::admitted_snapshot_redaction_matches_saved_snapshot_redaction` | `serde_json::to_string(&redact_snapshot(&snapshot)).unwrap().into_bytes()` | The saved MySQL fixture |
| `redact/mod.rs::admitted_postgres_and_mssql_snapshot_redaction_matches_saved_output` | The same saved redactor serialization | PostgreSQL then SQL Server |
| `redact/tests.rs::scoped_snapshot_redaction_matches_saved_for_mixed_engine_plans` | The same saved redactor serialization | One snapshot with foreign current and retained plans |
| `redact/tests.rs::scoped_finding_redaction_matches_saved_for_each_engine` | `serde_json::to_string(&saved).unwrap().into_bytes()` after the saved finding redactor | Built-in roster presentation order |
| `redact/tests.rs::scoped_partition_bounds_use_the_engines_default_quotes` | `serde_json::to_vec(&redact_snapshot(&snapshot)).unwrap()` | MySQL then PostgreSQL |
| `sql/scoped_parity.rs::scoped_write_target_resolution_matches_saved_entry` | `serde_json::to_vec(&serde_json::to_value(saved).unwrap()).unwrap()` after `resolve_write_targets` | Built-in roster presentation order |
| `telemetry/contracts_tests.rs::export_refusals_distinguish_payload_identity_and_normalized_row` | `serde_json::to_vec(&saved).unwrap()` after `ExportedRecord::new` | The original two literal test rows in their original order |

For the SQL Server constraint row, use the fixture in `fe5e8629a:crates/culprit-core/src/telemetry/contracts_tests.rs` in `scoped_export_checks_the_dataset_and_record_owner_before_normalizing`. After the fixture builds `matched`, `capture` and `native_row`, capture `ExportedRecord::new(&matched, &capture, native_row.clone()).unwrap().payload_sha256().unwrap()`. The saved digest method already hashes the complete record in its wire representation. Do not serialize it again or hash the digest string.
