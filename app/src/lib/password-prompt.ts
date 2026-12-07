import { errorMessage } from "./api";
import type { ConnectionsApi } from "./api/connections";

/** Validate that a saved connection accepts password storage before opening any password input. */
export async function requestPasswordPrompt(
  name: string,
  client: Pick<ConnectionsApi, "validatePasswordTarget">,
): Promise<{ ok: true } | { ok: false; error: string }> {
  try {
    await client.validatePasswordTarget(name);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: errorMessage(e).message };
  }
}
