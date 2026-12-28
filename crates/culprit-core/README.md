# culprit-core

## Purpose

Compose admitted database evidence into native snapshots, diagnoses and reports.

## Responsibilities

- Assemble native facts over Model and Protocol contracts.
- Register engine analysis policies, check declarations and operational sections.
- Prepare and refine evidence, rank findings and annotate plans.
- Build live and retained reports and export their TypeScript contracts.

## How it fits

Workspace binds settled driver results to Core. Native reports combine portable analysis with the admitted engine’s evidence and policies.

## Main entry points

- [Model](src/model/mod.rs): snapshots, sessions and workload types.
- [Engine hosts](../culprit-provider-contract/src/lib.rs) return native values. The [provider roster](../culprit-provider-roster/src/provider.rs) presents them to Workspace.
- [Native registry](src/engines/native/registry.rs) pairs each native owner with its analysis policy.
- [Telemetry contracts](src/telemetry/mod.rs): identities, observations and delivery evidence.
