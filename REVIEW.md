# Reviewing provider changes

Use this review when a diff changes how Culprit reads, interprets, transports or displays database evidence. It applies to direct commits and pull requests. Start with one changed field or incident and follow it from the native read through a shared consumer. Include archive replay when the value is persisted.

| Review question | Where to look |
| --- | --- |
| Who issues the query and bounds its cost? | The source provider owns native reads, limits, cancellation and coverage. Editor catalog templates come from the selected dialect or provider. |
| Who knows what the value proves? | The engine specification owns reusable engine and product facts. The typed evidence rule owns native units, scope, reset, identity and the conditions for a verdict. Put a shared interpretation here once when Studio and the collector both need it. |
| What does the shared caller actually need? | Trace the type and the implementation. A query table needs a measured value to sort. A scheduler needs an authenticated question and result. If either caller also needs a native counter name, SQL fragment or provider policy to do its job, move that decision to its owner. |
| Can a saved capture answer the same question later? | Compare original and replayed identity, window, coverage and outcome. Keep stored discriminators and receipt identities compatible. Destination adapters own transport and preserve the evidence. |

Engine identity is appropriate when selecting a driver, parser or native detail panel. A helper that merely relocates a provider switch still leaves two owners if another consumer repeats the interpretation. Look for sibling callers before approving a new helper.

## Evidence to review

- For a change to shared behavior, exercise the same entry point with two providers that supply different evidence. Include the case most likely to produce a false diagnosis, such as missing coverage, a counter reset, or a measured zero. For a provider-only change, exercise its native contract and its immediate consumer.
- For an automatic follow-up, verify that the expected result advances the incident and that a missing or mismatched identity cannot advance it. For a new or expanded production read, review its scope, budget and measured cost on representative data.
- For dependency direction and semantic boundaries, run `python3 -B dev/check-boundaries.py`. CI runs the same check: it discovers source providers from their Cargo manifests, forbids sibling-provider imports (`SOURCES - {package}`), isolates pure `culprit-synthesis`, and enforces mechanical ratchets forbidding check-ID string switches in `refine/` and `dashboard/`, raw provider `source_id` literals in shared consumers, fail-open `demoApi` fallbacks, and new `Engine::` / `engine ===` branches outside `EngineSpec` (`engines/`). The checker also enforces engine ownership of native facts, datasets, questions, prerequisites, answers and replay choices across the CLI, MCP, scan engine and evidence pipeline. For a new native capture, trace collection discovery, focused admission, offline replay and scan attachment. Each shared entry point should accept the addition through its existing engine dispatch. A new shared dataset needs two providers that declare or collect it. Trace both providers to verify that the measurement has the same meaning. Review the actual consumers and record the tests that exercised that path.

Use the existing architecture map to locate the owner and the repository validation table to choose the final checks. [Architecture](docs/ARCHITECTURE.md) · [Validation](CLAUDE.md#validation-choose-the-scope-before-compiling)
