import { isApiError } from "./api";
import type { Plan } from "../gen/Plan";

// Only journal contention before admission may be retried. A running native plan always settles with its owner.
const admissionDelaysMs = [150, 350, 750, 1500];

async function readAfterAdmission(read: () => Promise<Plan>, signal: AbortSignal): Promise<Plan> {
  for (let attempt = 0; ; attempt++) {
    if (signal.aborted) throw signal.reason;
    try {
      return await read();
    } catch (error) {
      const delay = admissionDelaysMs[attempt];
      if (delay === undefined || !isApiError(error) || error.detail !== "source-admission-busy") throw error;
      await waitForAdmission(delay, signal);
    }
  }
}

function waitForAdmission(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) throw signal.reason;
  return new Promise((resolve, reject) => {
    const cancel = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", cancel);
      resolve();
    }, ms);
    signal.addEventListener("abort", cancel, { once: true });
  });
}

/** Query details remount when navigating. Keep their in-flight source ownership across row and tab changes. */
export class QueryPlanReads {
  private settled = Promise.resolve();

  read(load: () => Promise<Plan>, signal: AbortSignal): Promise<Plan> {
    const result = this.settled.then(() => readAfterAdmission(load, signal));
    this.settled = result.then(() => {}, () => {});
    return result;
  }
}

export const queryPlanReads = new QueryPlanReads();
