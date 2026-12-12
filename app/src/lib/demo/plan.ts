import type { Plan } from "../../gen/Plan";
import { engineFacts } from "../engines";
import { type ImportedPlan, planEvidence } from "../plan-file";
import { planSamples, sameSamplePlan } from "../plan-samples";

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

  const plan = planEvidence(saved);
  // Only a matching bundled plan can supply a trusted presentation.
  for (const sample of await planSamples()) {
    for (const captured of sample.plans) {
      if (sameSamplePlan(plan, planEvidence(captured))) return structuredClone(captured);
    }
  }
  return plan;
}
