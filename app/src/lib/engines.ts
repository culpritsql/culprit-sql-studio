import type { Ability as EngineAbility } from "../gen/Ability";
import type { Engine } from "../gen/Engine";
import type { DatabaseProduct } from "../gen/DatabaseProduct";
import type { EngineFacts } from "../gen/EngineFacts";
import type { Plan } from "../gen/Plan";
import type { SessionAction } from "../gen/SessionAction";
import type { NativeActivityIdentity } from "../gen/NativeActivityIdentity";
import engines from "../gen/engines.json" with { type: "json" };
import { t } from "./i18n";

/** Everything the app knows about each engine without a connection: its label, what it can answer, its session
 *  actions and why it refuses what it can't do. Written from the engine files in culprit-core (`engines/*.rs`) to
 *  `gen/engines.json` by its tests, so views, the desktop and the browser demo all answer as the engine does. */
const FACTS = engines as Record<Engine, EngineFacts>;

/** Every engine, in the order the engine files list them (`Engine::ALL`). */
export const ENGINES = Object.keys(FACTS) as Engine[];
/** Products and their execution providers, from the same generated catalog as core. */
export const PRODUCTS = ENGINES.flatMap((engine) => FACTS[engine].products.map((product) => ({ ...product, engine })));

/** Admit only generated profiles. Every member of the generated roster has a complete profile. */
export function admitEngine(id: string): EngineFacts | undefined {
  return Object.hasOwn(FACTS, id) ? FACTS[id as Engine] : undefined;
}

export function unsupportedEngineMessage(id: string): string {
  return t("engine.registry.unsupported", { engine: id });
}

export class UnsupportedEngineError extends Error {
  readonly code = "unsupported";
  readonly hint = null;

  constructor(readonly engine: string) {
    super(unsupportedEngineMessage(engine));
  }
}

export function engineFacts(engine: string): EngineFacts {
  const facts = admitEngine(engine);
  if (!facts) throw new UnsupportedEngineError(engine);
  return facts;
}

export const sqlSyntax = (engine: Engine) => admitEngine(engine)?.sql_syntax;
export const statementMetrics = (engine: Engine) => engineFacts(engine).statement_metrics;
/** The meaning of a collected constraint issue comes from the engine, independently of its SQL grammar. */
export function constraintLabel(engine: Engine): string {
  switch (engineFacts(engine).constraint_validation) {
    case "optimizer-trust": return t("ui.beyond_time.constraints.untrusted");
    case "check-exclusion": return t("ui.beyond_time.constraints.not_validated");
    case "deferred": return t("ui.beyond_time.constraints.deferred");
    case "unsupported": return t("check.untrusted_constraint.metric.constraints");
  }
}
export const connectionSecurityFacts = (engine: Engine) => engineFacts(engine).connection_security;
export const evidencePresentation = (engine: Engine) => engineFacts(engine).evidence_presentation;
export const waitSampling = (engine: Engine) => engineFacts(engine).wait_sampling;

function productIdentity(facts: EngineFacts | undefined, product?: string | null) {
  const products = facts?.products;
  return products?.find((p) => p.prefix !== null && product?.startsWith(p.prefix)) ?? products?.[0];
}

/** Branding follows the product the provider actually identified, without changing its execution engine. */
export function databaseProduct(engine: Engine, product?: string | null): DatabaseProduct {
  return productIdentity(admitEngine(engine), product)?.id ?? engine;
}

/** The engine's name in sentences: "SQL Server", "PostgreSQL", "MySQL", "SQLite". */
export function engineLabel(engine: Engine): string {
  return admitEngine(engine)?.label ?? engine;
}

/** How a person connects to the engine: its name where they pick it, whether it's a file they choose, and what they
 *  paste otherwise (`accepts` is a message key). */
export function connectFacts(engine: Engine): EngineFacts["connect"] {
  return engineFacts(engine).connect;
}

/** What a scan of the engine can't establish, in the app's language. */
export function engineLimitations(engine: Engine): string[] { return engineFacts(engine).limitations.map((key) => t(key)); }

/** Why a scan has no waits, in the engine's own terms. */
export function waitHistoryExplanation(engine: Engine, product: string): string {
  const identity = productIdentity(engineFacts(engine), product);
  return t(identity?.wait_history_override ?? evidencePresentation(engine).wait_history);
}

export type Ability = EngineAbility;

export function can(engine: Engine, ability: Ability): boolean {
  return engineFacts(engine).abilities[ability];
}

/** The error the engine gives for something it can't do, as the desktop returns it. */
export function refusal(engine: Engine, ability: Ability): { code: "unsupported"; message: string; hint: string | null } {
  const r = engineFacts(engine).refusals[ability];
  // The engine's messages say its label and the ability's id where they need them, as the desktop says them.
  const args = { engine: engineLabel(engine), ability };
  return {
    code: "unsupported",
    message: r ? t(r.message, args) : t("ui.engines.refused", args),
    hint: r?.hint ? t(r.hint, args) : null,
  };
}

/** What Live may do to another session on this engine, outside production. */
export function sessionActions(engine: Engine): SessionAction[] {
  return engineFacts(engine).session_actions;
}

/** The provider's Live label for a native actor; the generation remains separate in the evidence key. */
export function liveSessionId(engine: Engine, identity: NativeActivityIdentity): string {
  switch (engineFacts(engine).session_id_format) {
    case "native-id": return identity.id;
    case "native-id-and-generation": return `${identity.id}/${identity.generation}`;
  }
}

/** The engine's word for a statement that is waiting ("suspended" on SQL Server). */
export function waitingState(engine: Engine): string {
  return engineFacts(engine).waiting_state;
}

export function measuresRuns(engine: Engine): boolean {
  return can(engine, "measures_runs");
}

/** The server's name in sentences: "SQL Server", "PostgreSQL", "MySQL" or "MariaDB". */
export function serverName(engine: Engine, product?: string | null): string {
  return productIdentity(admitEngine(engine), product)?.label ?? engineLabel(engine);
}

/** The engine a plan came from, telling MariaDB's plans from MySQL's. */
export function planEngineName(plan: Pick<Plan, "engine" | "props">): string {
  return serverName(plan.engine, plan.props?.flavor);
}
