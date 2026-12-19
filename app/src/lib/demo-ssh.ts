import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { SshConfig } from "../gen/SshConfig";

function jumpHost(ssh?: SshConfig | null): string {
  return JSON.stringify([ssh?.destination, ssh?.port]);
}

/** A demo saved connection can return to an earlier tunnel during the same session. */
export class DemoSshTargets {
  private readonly routes = new Map<string, Map<string, string>>();

  update(current: ConnectionInfo, ssh: SshConfig | null): ConnectionInfo {
    const scope = current.preference_scope;
    const known = this.routes.get(scope) ?? new Map([[jumpHost(current.ssh), scope]]);
    const endpoint = jumpHost(ssh);
    const next = known.get(endpoint) ?? crypto.randomUUID();
    known.set(endpoint, next);
    this.routes.set(scope, known);
    this.routes.set(next, known);
    return { ...current, ssh: ssh ?? undefined, preference_scope: next };
  }
}
