# Review retired collector storage

A fresh collector generation leaves its predecessor on disk and in the recovery store. The chart mounts one
`generations/<name>/` directory on a retained claim. A new mount hides the old directory from that pod. Publication
also leaves the original captures in the recovery store so an investigation can be verified later.

Review a **whole generation** together, including its recovery prefix and its directory on the claim.
A plan pack can hold many statements, and several intervals can refer to the same plan. A recently opened
investigation may depend on the oldest object in the prefix. Keep every object in the generation until its last
reference expires. Never attach an age-based deletion rule to the active prefix or its parent.

[The review tool](../deploy/collector/archive_review.py) reads two local metadata files and prints JSON. It has no
storage client, credential input or deletion command. The storage and investigation owners supply the evidence.
An eligible result identifies candidates for human review and confers no authority to remove data.

## 1. Declare the scope

Set the retention period and capacity budgets for each environment. These numbers are examples. Include every
active, retired and unidentified generation in the inventory scope. Use the same aliases for containers and claims
throughout. For multiple independent shards, review each shard with its own prefixes, directories and budget.
Save this example as `policy.json`. The commands below use Python 3.11 or later.

```json
{
  "environment": "garden",
  "retention_days": 30,
  "capacity_bytes": {"archive": 200000000000, "pvc": 10737418240},
  "generations": {
    "spring": {
      "state": "retired",
      "retired_at": "2025-03-01T10:00:00Z",
      "archive": "bucket/garden/spring/",
      "pvc": "claim/generations/spring/"
    },
    "summer": {
      "state": "active",
      "archive": "bucket/garden/summer/",
      "pvc": "claim/generations/summer/"
    }
  }
}
```

Only `retired` is eligible. Missing or unknown states stay on hold. Each root must name a separate directory or
prefix ending in `/`. The tool rejects nested roots, duplicates and ambiguous path components. Keep any unscoped
legacy data on hold until its ownership is known.

## 2. Inventory both stores

Export metadata to a local UTF-8 JSON Lines file. Use the storage inventory or a read-only listing of the private
recovery container, then a listing of the whole claim including directories outside the current mount. The
`culprit_collector_archive_root_bytes` metric measures one index object. It cannot supply either inventory.

Begin with an environment, the time the listing finished and independent completeness flags. Only mark a listing
complete after verifying its scope and consuming every page. Include one row per object or regular file, ordered by
`(store, path)` with bytewise comparison of the ASCII names. Use relative paths with letters, digits, dot, underscore,
hyphen and slash. Use a provider version or ETag for each object and a stable file identity that changes on a write
for each local file. Keep timestamps in UTC with a trailing `Z`. Leave a listing incomplete if links, inaccessible
items or unsupported keys prevented an accurate count. Exclude credentials, query text and object contents.

Save this small example as `inventory.jsonl`.

```jsonl
{"environment":"garden","listed_at":"2025-05-01T10:00:00Z","complete":{"archive":true,"pvc":true}}
{"store":"archive","path":"bucket/garden/spring/recovery.json","bytes":42,"modified":"2025-03-01T10:00:00Z","version":"e1"}
{"store":"archive","path":"bucket/garden/summer/recovery.json","bytes":71,"modified":"2025-05-01T09:00:00Z","version":"e2"}
{"store":"pvc","path":"claim/generations/spring/state/outbox/journal.sqlite3","bytes":4096,"modified":"2025-03-01T10:00:00Z","version":"f1"}
{"store":"pvc","path":"claim/generations/summer/state/outbox/journal.sqlite3","bytes":8192,"modified":"2025-05-01T09:00:00Z","version":"f2"}
```

```sh
python3 -B deploy/collector/archive_review.py policy.json inventory.jsonl
```

The first report holds both generations. The `storage` totals include unassigned items. Each store has an
`at_capacity` flag when listed bytes reach its budget. Compare consecutive reports to track growth. Also check the
claim's actual free space and provider billing for allocation, snapshots and older object versions. Reaching a
budget calls for a capacity review. It never makes a generation eligible.

## 3. Check every dependency

First [drain delivery with the old version](collector.md#move-a-collector-to-074) and verify that the writer has
stopped. Save the final status, including all pending and quarantined work. Explicitly record what happened to any
quarantines. If a counter could not be collected, leave it out and keep the generation on hold.

| Review field | Evidence |
| --- | --- |
| `writer_stopped` | No pod, worker, recovery job or other writer still owns the generation. |
| `pending_captures`, `undelivered_ranges` | Final `culprit_collector_outbox_pending_captures` and `culprit_collector_undelivered_ranges` readings. |
| `pending_diagnoses` | Reconcile `culprit_collector_synthesis_pending_captures` and failed work with the archive and local queues. |
| `quarantined` | Unresolved captures and ranges across the outbox, archive and delivery journals. |
| `recovery_references` | Remaining restore, rollback, backup or replay dependencies. |
| `investigation_references`, `plan_references` | Remaining references from retained cases, saved reports, warehouse answers and their exact plans, including shared bodies. |
| `retained_case_reopened` | Reopen a retained case and verify its original evidence and plan in a read-only rehearsal where the entire proposed retirement set is absent. |

The archive owner reviews the byte totals, counts and fingerprints of both stores. Copy the full
`generations.spring.inventory` object from the reviewed report into `generations.spring.review.inventory`.
Record the checks and review expiry in that same `review` object. The placeholders below deliberately cannot pass.

```json
{
  "checked_at": "2025-05-01T10:15:00Z",
  "valid_until": "2025-05-02T10:15:00Z",
  "writer_stopped": true,
  "pending_captures": 0,
  "undelivered_ranges": 0,
  "pending_diagnoses": 0,
  "quarantined": 0,
  "recovery_references": 0,
  "investigation_references": 0,
  "plan_references": 0,
  "retained_case_reopened": true,
  "inventory": {
    "archive": {"count": 1, "bytes": 42, "sha256": "<reviewed archive digest>"},
    "pvc": {"count": 1, "bytes": 4096, "sha256": "<reviewed directory digest>"}
  }
}
```

Take a fresh complete inventory after the review. The later of retirement and the last write to either store
starts the retention period. Both stores must remain unchanged, including object names and versions. Missing
evidence, nonzero counters or an expired review hold the pair. An incomplete listing or an unassigned item
holds the whole environment. Malformed input exits with an error and produces no candidate report.

## 4. Review the exact candidates

```sh
python3 -B deploy/collector/archive_review.py policy.json inventory.jsonl --members spring
```

A successful command means the review ran. Inspect `eligible` and `holds` for each generation. Only an eligible
generation has `members` in the output when requested. A page contains up to 500 names. For the next page, pass
`--after-line` with the returned `next_after_line` value on the same listing. Keep the policy, evidence, inventories
and decisions together. Recheck writer ownership, all references and current versions before any separately
approved cleanup. If anything changes, stop and repeat the review. Afterwards audit the exact objects and files
removed, then reopen the retained case and verify its evidence again.
