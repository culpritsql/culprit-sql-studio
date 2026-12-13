import {
  init, parsePlan, diffPlans, parseDeadlock, parseXel, parseExtendedEventsXml, exportPlan, ParserError,
  prepareCapturedQuery, prepareEditorSql, editorPreview, type PreparedEditorSql, type CapturedEditorQuery, type EditorPreview,
  type Deadlock, type Engine, type CoreError,
  type ExportFile, type ExportOptions, type ExtendedEventsBatch, type NativeLogLimits, type Plan, type PlanDiff,
  type AnyNativePlan, type PlanIndexHint, type PlanRelationKind, type PlanRelationName, type PlanRule, type PortablePlan,
} from "../pkg/index.js";

// Consumers keep the same native types on the public package entry point.
export type {
  ClickHousePlanFacts, MssqlExtendedEventKind, MssqlExtendedEventObservation, MssqlPlanFacts, YugabytePlanFacts,
} from "../pkg/index.js";

// Type-only consumer compiled with NodeNext. No app, Tauri, provider or generated model copy is required at runtime.
export async function portableContract(source: string, bytes: Uint8Array, engine: Engine): Promise<ExportFile> {
  await init();
  const prepared: PreparedEditorSql = prepareEditorSql(engine, source);
  const captured: CapturedEditorQuery = prepareCapturedQuery(engine, source, null, null);
  const preview: EditorPreview | null = editorPreview(engine, { schema: "app", table: "orders", filter: null, order: null, limit: 10 });
  void prepared; void captured; void preview;
  const plan: Plan = parsePlan(source, engine);
  const version: 1 = plan.plan_version;
  const portable: PortablePlan = plan;
  const companion: AnyNativePlan | undefined = plan.native;
  const relationKind: PlanRelationKind | undefined = portable.root.facts.relation_kind;
  const partitionParent: PlanRelationName | undefined = portable.root.names?.partition_parent;
  const hint: PlanIndexHint | undefined = portable.index_hints[0];
  const target: PlanRelationName | null = hint?.target ?? null;
  const rule: PlanRule | undefined = portable.insights?.items[0]?.rule;
  void version; void companion; void relationKind; void partitionParent; void target; void rule;
  const diff: PlanDiff = diffPlans(plan, "before", plan, "after");
  // @ts-expect-error Standalone comparisons cannot associate statistics with a plan.
  diffPlans(plan, "before", plan, "after", { statistics: [], taken_at: null });
  const deadlocks: Deadlock[] = parseDeadlock(source);
  const limits: Partial<NativeLogLimits> = { records: 512 };
  const xelBatch: ExtendedEventsBatch = parseXel(bytes, limits);
  const xmlBatch: ExtendedEventsBatch = parseExtendedEventsXml(source, limits);
  const options: ExportOptions = { redact: true, notes: [] };
  void diff; void deadlocks; void xelBatch; void xmlBatch;
  try {
    return exportPlan(plan, "portable", "markdown", options);
  } catch (error) {
    if (error instanceof ParserError) {
      const original: CoreError = error.error;
      void original.code; void original.hint; void original.detail;
    }
    throw error;
  }
}
