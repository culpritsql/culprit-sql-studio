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
| `sql/scoped_parity.rs::scoped_write_target_resolution_matches_saved_entry` | `serde_json::to_vec(&serde_json::to_value(saved).unwrap()).unwrap()` after `resolve_write_targets` on the `UPDATE orders` input | SQL Server, PostgreSQL, YugabyteDB, MySQL, SQLite, ClickHouse |
| `telemetry/contracts_tests.rs::export_refusals_distinguish_payload_identity_and_normalized_row` | `serde_json::to_vec(&saved).unwrap()` after `ExportedRecord::new` | The original two literal test rows in their original order |

For the SQL Server constraint row, use the fixture in `fe5e8629a:crates/culprit-core/src/telemetry/contracts_tests.rs` in `scoped_export_checks_the_dataset_and_record_owner_before_normalizing`. After the fixture builds `matched`, `capture` and `native_row`, capture `ExportedRecord::new(&matched, &capture, native_row.clone()).unwrap().payload_sha256().unwrap()`. The saved digest method already hashes the complete record in its wire representation. Do not serialize it again or hash the digest string.

## Stage 3 plan wire migration

The five whole-snapshot tests above pin 12 outputs on the current wire. The audit captured each output at `20a22b069`. Compared with the fixtures and serializer at `089e6d41d`, the changes are the populated operator `names.relation` and `names.index` fields and the two SQL Server index hints whose typed `target` fields were previously null. Plan redaction strips catalog qualifiers from typed relation names and hint targets when the plan's policy requires it. The fixtures at `089e6d41d` already have snapshot format 64 and plan version 1.

To check the original digest for each case, remove the operator `names`, replace each typed hint `target` with its corresponding legacy `table` string, remove each `plan_version`, and set the snapshot `format` to 63. Keep all other JSON bytes in order, including the scalar spellings. All 12 normalized outputs reproduced the existing saved-path digests. The test for CTE write targets separately checks that `UPDATE q` resolves to `orders` and that changing the statement to `UPDATE orders` clears the resolved CTE target.

## Format 65 snapshots

The whole-output redaction digests for plain MySQL and PostgreSQL, mixed-owner
plans, and the MySQL partition-bound case use the format 65 bytes observed in
the gate. The PostgreSQL partition-bound case compares the complete result
against the pinned PostgreSQL projection with that bound and setting added.
SQL Server pins the masked statements, preserved plan identity and timing,
and stable wire round trip. The CTE test compares the complete snapshot to
the format 65 input with only the intended changes applied.

## Format 66 and canonical Jobs rows

Format 66 stores a job's source, observation key, scheduler state, qualified
UTC instant, metrics and localized guidance in one shared row. Five saved
outputs cover whole-report replay and redaction of PostgreSQL, MySQL and
mixed-engine plans. In each output, restoring only the serialized snapshot
format number reproduced the previous SHA-256. The replay report contains two
such fields because it retains its analysis input. The Jobs tests exercise
the row payload on scans that actually contain scheduler observations.

The full PostgreSQL replay now includes typed finding roles. Its current output adds five index-advice roles, propagates five fix kinds and records three causes. Replacing only those changed finding facts with their prior bytes reproduces the previous full report digest, `37934f17e346c147a04f6a38f096283c89ad55c4e03f63e91ba24b3f2ccf14d8`. The tests that consume these roles cover index additions, cleanup advice and guidance when executable SQL is absent.

## Format 67 and terminal database query history

The four redaction pins and the full PostgreSQL replay pin cover the current serialized bytes. Changing only the snapshot format from 66 to 67 in the independently captured outputs reproduced all five expected digests. The replay contains two snapshot envelopes. The ClickHouse fixture additionally publishes terminal database history in both its capability and its workload.
