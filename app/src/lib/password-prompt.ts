import { errorMessage } from "./api";
import type { ConnectionsApi } from "./api/connections";
import type { SavedConnectionTarget } from "./saved-target";

/** Validate that a saved connection accepts password storage before opening any password input. */
export async function requestPasswordPrompt(
  target: SavedConnectionTarget,
  client: Pick<ConnectionsApi, "validatePasswordTarget">,
): Promise<{ ok: true } | { ok: false; error: string }> {
  try {
    await client.validatePasswordTarget(target);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: errorMessage(e).message };
  }
}
