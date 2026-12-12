import type { Plan } from "../../gen/Plan";
import { engineFacts } from "../engines";
import { type ImportedPlan, planEvidence, planForFile } from "../plan-file";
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

  // Accept a complete bundled sample or its saved form. Evidence alone cannot
  // authorize replacing restrictions recorded by a different scan.
  for (const sample of await planSamples()) {
    for (const captured of sample.plans) {
      if (sameSamplePlan(captured, saved) || sameSamplePlan(planForFile(captured), saved)) return structuredClone(captured);
    }
  }

  const plan = planEvidence(saved);
  // The demo cannot verify per-rule advice. Preserve a restriction for the
  // desktop reader on re-export without trusting imported prose or SQL.
  if (saved.insights != null) plan.insights = { scan_context: true, items: [], note: null };
  return plan;
}
