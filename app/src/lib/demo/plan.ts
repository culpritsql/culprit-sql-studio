import type { Plan } from "../../gen/Plan";
import { engineFacts } from "../engines";
import { planSamples, sameSamplePlan } from "../plan-samples";

type ImportedPlan = Omit<Plan, "insights" | "view"> & { insights?: unknown; view?: unknown };

// The demo has no native parser to recompute a saved plan's view or advice.
function evidence({ insights: _insights, view: _view, ...plan }: ImportedPlan): Plan {
  return plan;
}

export async function parseDemoPlan(text: string): Promise<Plan | null> {
  let saved: ImportedPlan | null;
  try {
    saved = JSON.parse(text);
  } catch {
    return null;
  }
  if (saved?.plan_version !== 1 || typeof saved.engine !== "string"
    || typeof saved.root?.op !== "string" || !Array.isArray(saved.root.children)) return null;
  engineFacts(saved.engine);

  const plan = evidence(saved);
  // Only a matching bundled plan can supply a trusted presentation.
  for (const sample of await planSamples()) {
    for (const captured of sample.plans) {
      if (sameSamplePlan(plan, evidence(captured))) return structuredClone(captured);
    }
  }
  return plan;
}
