# Measuring architecture changes

Run these commands from a clean checkout at the revision under review. Keep receipts outside the repository. The report records the source revision and flags tracked changes.

## Source and adapter probes

```sh
receipts="$(mktemp -d)"
python3 -B dev/architecture_metrics.py --include-paths > "$receipts/source.json"
```

The report verifies [the dependency guide](../docs/DEPENDENCIES.md) against the manifests. Each direct workspace importer and dependency pair counts once across all platforms, runtime and build dependencies, including optional edges. A pair counts as optional only when every declaration is optional.

The source inventory uses the boundary checker's engine and product spellings. It counts matching files and occurrences in reachable Rust modules outside `crates/engines`, and in the app and public TypeScript packages. It includes identifiers, strings and catalog keys. It excludes comments, Rust documentation, test-only modules, generated UI bindings and UI tests. Examples and the fixture support they load have their own counts. Use `--include-paths` to review the individual files. A match can be a legitimate binding or a display label. Assess domain ownership separately with `dev/check-boundaries.py`.

Each production Rust package outside the engine directories also reports `code_lines`. The count includes nonblank lines of reachable Rust syntax after removing comments, documentation attributes, test-only code and literal contents. A multiline SQL string can match an engine name in the inventory without counting its SQL text as Rust. A line with a declaration or delimiter still counts. This is a source measure before macro expansion. It uses the same module selection across revisions.

Use `--include-paths` to include `code_lines_by_path` for each package. To examine Core, read `outside_engine_directories.production.culprit-core.code_lines` in the JSON report. Compare that number with the previous revision measured by the same command. Use the count to locate code to review. Acceptance depends on the [ownership of each decision](../docs/ARCHITECTURE.md#reviewing-a-change-that-crosses-engines), the dependencies in the shared packages and the scope of a real change. Keep necessary typed bindings in their composition root.

If the experiment commits are available locally, record the files changed against each first parent.

```sh
python3 -B dev/architecture_metrics.py --read-probe defb2f349 --store-probe b37848eb6 \
  > "$receipts/probes.json"
```

The SQLite read touched three files in SQLite Knowledge and its provider tests. The memory store touched eight files including its two new crate files, two existing manifests, the lockfile and two test changes. The single production Rust registration outside the adapter was in the store registry. Pass the corresponding commits when repeating either experiment.

## Warm Knowledge edit

Use an isolated checkout with its ordinary development profile and cache. Run the same command until all emitted compiler artifacts are fresh.

```sh
cargo check --message-format=json --locked --workspace --exclude culprit-app --lib --bins \
  > "$receipts/warm.jsonl"
```

Temporarily change only `METADATA_TIMEOUT_MS` from 250 to 249 in `crates/engines/sqlite/knowledge/src/file.rs`. Run the identical command with a separate output file. Restore the original line immediately, even if the command fails. Verify the checkout is clean before producing the report.

```sh
cargo check --message-format=json --locked --workspace --exclude culprit-app --lib --bins \
  > "$receipts/edited.jsonl"
```

```sh
git diff --exit-code
python3 -B dev/architecture_metrics.py \
  --rebuild culprit-sqlite-knowledge "$receipts/warm.jsonl" "$receipts/edited.jsonl" \
  > "$receipts/rebuild.json"
```

The report requires successful builds, matching compiler targets, profiles and features, zero baseline rebuilds, and a rebuild of the edited owner. `rebuilt_packages` lists the actual dirty workspace packages. `possible_consumers_including_optional_targets` is the wider reverse manifest graph, including desktop and optional features. A rebuild outside that graph fails the measurement.

## External dependency atlas

Capture the exact revision with its locked graph. The optional HTML comparison uses the existing standalone atlas as the template. Preserve its measured staging baseline and write a separate preview.

```sh
git rev-parse HEAD > "$receipts/metadata.sha"
cargo metadata --locked --all-features --format-version 1 > "$receipts/metadata.json"
python3 -B dev/architecture_metrics.py \
  --metadata "$receipts/metadata.json" --metadata-revision "$(cat "$receipts/metadata.sha")" \
  --atlas-template ../culprit-package-dependencies.html --atlas-output "$receipts/preview.html" \
  > "$receipts/graph.json"
```

The atlas includes all resolved packages and target conditions. Its direct workspace edges must agree with the guide. The preview replaces historical projections with the measured graph. Review the baseline, dependency filters, package index and changes in the browser. Omitting `--atlas-output` checks an existing atlas byte for byte without modifying it.

```sh
python3 -B dev/architecture_metrics.py \
  --metadata "$receipts/metadata.json" --metadata-revision "$(cat "$receipts/metadata.sha")" \
  --atlas-template "$receipts/preview.html"
```

The source, probe, rebuild and atlas options can be combined in a single invocation. A metadata revision is accepted only when its manifests and lockfile match the checkout.
