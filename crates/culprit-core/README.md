# culprit-core

## Purpose

Compose admitted database evidence into native snapshots, diagnoses and reports.

## Responsibilities

- Assemble native facts over Model and Protocol contracts.
- Register engine analysis policies, check declarations and operational sections.
- Prepare and refine evidence, rank findings and annotate plans.
- Build live and retained reports and export their TypeScript contracts.

## How it fits

Provider Roster converts settled driver results into Core’s snapshot and telemetry types. Workspace selects providers and manages their lifecycle. Core combines portable analysis with the admitted engine’s evidence and policies.

## Main entry points

- [Model](src/model/mod.rs) defines snapshots, sessions and workload types.
- [Engine hosts](../culprit-provider-contract/src/lib.rs) return native values. The [provider roster](../culprit-provider-roster/src/provider.rs) presents them to Workspace.
- [Engine policies](src/engines/own_policies.rs) come from the selected [Knowledge owners](../culprit-knowledge-roster/src/lib.rs).
- [Telemetry contracts](src/telemetry/mod.rs) describe identities, observations and delivery evidence.
