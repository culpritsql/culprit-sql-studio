import type { Engine } from "../gen/Engine";
import type { EngineFacts } from "../gen/EngineFacts";
import engines from "../gen/engines.json" with { type: "json" };

export const seventh = "seventh" as Engine;
export const unknownEngine = "unregistered" as Engine;

const abilities = {
  sessions: false, wait_sample: false, deadlocks: false, measures_runs: false, plan_estimates: false,
  writes: false, periods: false, last_actual_plan: false, operator_progress: false, sign_in: false,
} satisfies EngineFacts["abilities"];

const profile = {
  label: "Seventh",
  default_port: null,
  page_size_kb: null,
  // The legacy shape requires one of the existing syntax tags until grammar facts go on the wire.
  sql_syntax: "sqlite",
  products: [{ id: seventh, label: "Seventh product", prefix: null, wait_history_override: null, plan_format: "ui.plan_objects.none" }],
  connect: { choice: "Seventh", file: true, ssh: false, example: "/tmp/example.seventh", accepts: "ui.new_connection_form.accepts" },
  connection_security: null,
  abilities,
  refusals: Object.fromEntries(Object.keys(abilities).map((ability) => [ability, { message: "ui.engines.refused", hint: null }])),
  evidence_presentation: {
    storage_about: "ui.indexes.none", storage_untimed: "ui.indexes.none",
    health_empty: "ui.queries.no_history_detail", generic_plan_context: "ui.plan_objects.none",
    statistics_freshness: "unavailable", statistics_absence_known: false, workload_windowed_by_default: false,
    deadlock_source: "evidence.no_history", wait_history: "evidence.no_history",
    deadlock_time_window: false, retained_actual_plans: false,
  },
  partition_tail: "unknown",
  statement_metrics: {
    planning: "planning", planning_label: "core.engines.planning.planning", planning_setting: null, compilation_history: false,
    reads: "rows_read", reads_label: "common.metric.rows", write_rows: null, lock_time: false, log: "unavailable",
    log_name: "ui.beyond_time.unknown", log_label: "ui.beyond_time.unknown", missing_costs_note: null, errors_note: null,
    runtime_note: "evidence.no_history", runtime_histogram_note: null, runtime_cache_note: null,
  },
  constraint_validation: "unsupported",
  cleanup_evidence: "unavailable",
  session_actions: [],
  session_id_format: "native-id",
  waiting_state: "waiting",
  limitations: [],
  integrity_history_note: null,
  wait_sampling: null,
  native_plan_extension: null,
  native_plan_save_label: "ui.plan_objects.none",
  native_plan_save_hint: "ui.plan_objects.none",
  at_prefixed_compiled_parameters: false,
  primary_key_size_note: null,
  distributed_query_workers: false,
} satisfies EngineFacts;

export function installSeventhProfile() {
  Object.assign(engines, { [seventh]: profile });
  return () => Reflect.deleteProperty(engines, seventh);
}

export function withSeventhProfile(test: () => void) {
  const remove = installSeventhProfile();
  try {
    test();
  } finally {
    remove();
  }
}
