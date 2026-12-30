# Reviewing provider changes

Use this review when a diff changes how Culprit reads, interprets, transports or displays database evidence. It applies to direct commits and pull requests. Start with one changed field or incident and follow it from the native read through a shared consumer. Include archive replay when the value is persisted.

| Review question | Where to look |
| --- | --- |
| Who issues the query and bounds its cost? | The source provider owns native reads, limits, cancellation and coverage. Editor catalog templates come from the selected dialect or provider. |
| Who knows what the value proves? | The portable owner profile supplies reusable engine and product facts. The engine's knowledge owns native units, scope, reset, identity and the conditions for a verdict. Scan and retained replay use that declaration. |
| What does the shared caller actually need? | Trace the type and the implementation. A query table needs a measured value to sort. A scheduler needs an authenticated question and result. If either caller also needs a native counter name, SQL fragment or provider policy to do its job, move that decision to its owner. |
| Can a saved capture answer the same question later? | Compare original and replayed identity, window, coverage and outcome. Keep stored discriminators and receipt identities compatible. Destination adapters own transport and preserve the evidence. |

Engine identity is appropriate when selecting a driver, parser or native detail panel. A helper that merely relocates a provider switch still leaves two owners if another consumer repeats the interpretation. Look for sibling callers before approving a new helper.

## Evidence to review

- For a change to shared behavior, exercise the same entry point with two providers that supply different evidence. Include the case most likely to produce a false diagnosis, such as missing coverage, a counter reset, or a measured zero. For a provider-only change, exercise its native contract and its immediate consumer.
- For an automatic follow-up, verify that the expected result advances the incident and that a missing or mismatched identity cannot advance it. For a new or expanded production read, review its scope, budget and measured cost on representative data.
- For dependency direction and semantic boundaries, run `python3 -B dev/check-boundaries.py`. Review the provider, knowledge, service and read-only adapter edges, typed ownership and the source inventory. For a native capture, trace collection discovery, focused admission, offline replay and scan attachment through the registered owner. A shared dataset needs two providers that declare or collect it. Trace both to verify the measurement has the same meaning.

## Guards to run before pushing

The [Guards workflow](.github/workflows/guards.yml) refuses a change that these commands refuse. The first seven take seconds, the last four compile. `python3 -B dev/repository_checks.py` runs the first eight and every Python test side by side, and finds new `test_*.py` files itself; add a part of a name to run only that.

| Command | What it asks |
| --- | --- |
| `cargo fmt --all --check` | Is the code formatted? |
| `python3 -B dev/budgets.py` | Did a count that may only fall go up, or go down without lowering its limit in `dev/budgets.toml`? |
| `python3 -B dev/gated_tests.py` | Does a pull request run every test, and on Windows the tests of code that asks for the operating system? What it leaves out needs a line with the reason in `dev/gated_tests.toml`. |
| `python3 dev/catalog.py stale --check` and `ownership --check` | Is every sentence translated from its current English, and does its owner hold it? |
| `python3 -B dev/dependency_page.py --check` | Does the dependency page match the manifests? |
| `python3 -B dev/shared_check_trial.py FOLDER` | Does forgetting a step of a new check or SQL Server read still fail? They work in a copy inside `FOLDER`. `--of new_incident_trial/one_engine` or `/all_engines` tries a new incident, `--of captured_read_trial` a SQL Server read, `--of captured_read_trial/sqlite` a SQLite read, and `--build` also each step that only a compiler or a test notices. |
| `python3 -B dev/declared_reads.py` | Does an engine's table have a row for each of its reads, and must a read still say everything about itself? |
| `python3 -B dev/check-boundaries.py` | Do dependencies and shared code keep to their direction? |
| `python3 -B dev/rule_mutation.py --since origin/main` | Does the owner's test notice each rule you changed? A rule without a test needs one, or a line with the reason in `dev/rule_mutation.toml`. |
| `python3 -B dev/new_engine_trial.py FOLDER` | Can an engine still be added with the listed steps? The copy goes into `FOLDER`, the build into `target/guards`. |
| `cargo check --locked -p PACKAGE`, then with `--all-targets` | Does the package compile alone, or does it need a feature that only another package asks for? `python3 -B dev/packages_alone.py` asks this of all, in about half an hour. |

Use the existing architecture map to locate the owner and the repository validation table to choose the final checks. [Architecture](docs/ARCHITECTURE.md) · [Validation](CLAUDE.md#validation-choose-the-scope-before-compiling)
