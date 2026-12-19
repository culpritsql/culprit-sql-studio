import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { ReportSummary } from "../gen/ReportSummary";
import type { SshConfig } from "../gen/SshConfig";
import { sameSsh } from "./ssh";

function jumpHost(ssh?: SshConfig | null): string {
  return JSON.stringify([ssh?.destination, ssh?.port]);
}

type DemoRoutes = {
  scopes: Map<string, string>;
  latest?: { ssh?: SshConfig; report: ReportSummary };
  revision: number;
};

/** Preferences follow the jump host. The last scan belongs to exactly one SSH route. */
export class DemoSshTargets {
  private readonly routes = new Map<string, DemoRoutes>();

  /** Returning to an earlier key cannot revive a scan started before the change. */
  capture({ preference_scope }: ConnectionInfo): () => boolean {
    const revision = this.routes.get(preference_scope)?.revision;
    return () => this.routes.get(preference_scope)?.revision === revision;
  }

  update(current: ConnectionInfo, ssh: SshConfig | null): ConnectionInfo {
    if (sameSsh(current.ssh, ssh)) return current;
    const scope = current.preference_scope;
    const known: DemoRoutes = this.routes.get(scope) ?? { scopes: new Map([[jumpHost(current.ssh), scope]]), revision: 0 };
    known.revision++;
    if (current.last_report) known.latest = { ssh: current.ssh, report: current.last_report };
    const endpoint = jumpHost(ssh);
    const next = known.scopes.get(endpoint) ?? crypto.randomUUID();
    known.scopes.set(endpoint, next);
    this.routes.set(scope, known);
    this.routes.set(next, known);
    const last_report = known.latest && sameSsh(known.latest.ssh, ssh) ? known.latest.report : null;
    return { ...current, ssh: ssh ?? undefined, preference_scope: next, last_report };
  }
}
