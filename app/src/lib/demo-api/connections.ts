import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { DiscoveredDatabase } from "../../gen/DiscoveredDatabase";
import type { NewConnection } from "../../gen/NewConnection";
import type { ConnectionsApi } from "../api/connections";
import type { DiscoveryApi } from "../api/discovery";
import { demoConnectionPreview } from "../demo-connection-previews";
import { discoveryPage } from "../discovery-results";
import { validateDemoPastedSecurity, validateDemoSettings } from "../demo-security";
import { t } from "../i18n";
import { delay, desktopOnly, unsupported } from "./availability";
import { discoverSample, importSample } from "./fixtures";
import type { DemoWorkspace } from "./workspace";

async function unavailableNewConnection(draft: NewConnection): Promise<never> {
  validateDemoPastedSecurity(draft.input, draft.engine, draft, draft.auth);
  return unsupported();
}

function requirePasswordAuth(current: ConnectionInfo) {
  if (current.auth !== "password") throw { code: "invalid_input", message: t("ui.demo_api.unsupported"), hint: null };
}

type Previews = DiscoveryApi & Pick<ConnectionsApi, "importCandidates" | "importSkipped" | "importConnections">;

function connectionPreviews({ connections, addConnections }: Pick<DemoWorkspace, "connections" | "addConnections">): Previews {
  const imports = demoConnectionPreview("import", () => t("engine.import.preview_changed"));
  const discoveries = demoConnectionPreview("discovery", () => t("engine.discovery.preview_changed"));
  const publishDiscoveries = (items: DiscoveredDatabase[], signal?: AbortSignal) => {
    signal?.throwIfAborted();
    const page = discoveryPage(items);
    return { ...page, items: discoveries.publish(page.items) };
  };
  async function discover(cloud: "azure" | "aws", terms: string[], regions: string[], signal?: AbortSignal) {
    await delay(400);
    const sample = await discoverSample();
    const saved = connections();
    const selected = sample
      .filter((d) => (d.cloud ?? "azure") === cloud)
      .filter((d) => regions.length === 0 || regions.includes(d.region ?? ""))
      .filter((d) => terms.every((term) => `${d.database} ${d.server}`.toLowerCase().includes(term.toLowerCase())))
      .map((d) => ({
        ...d,
        saved_as: saved.find((c) => c.name === d.saved_as || (c.host === d.host && c.database === (d.database || null)))?.name ?? null,
      }));
    return publishDiscoveries(selected, signal);
  }
  return {
    discoverAzure: (terms, signal) => discover("azure", terms, [], signal),
    discoverAws: (terms, regions, signal) => discover("aws", terms, regions, signal),
    addDiscovered: async (items) => addConnections(discoveries.save(items, connections())),
    importCandidates: async (source) => {
      await delay(250);
      const sample = await importSample();
      const saved = connections();
      return imports.publish(sample
        .filter((c) => source === null || c.source === source)
        .map((c) => ({ ...c, saved_as: saved.find((x) => x.host === c.host && x.database === c.database)?.name ?? null })));
    },
    importSkipped: async () => [],
    importConnections: async (items) => addConnections(imports.save(items, connections())),
  };
}

export function demoConnections(workspace: DemoWorkspace): ConnectionsApi & DiscoveryApi {
  const { connections, editConnection, savedConnection, removeConnection, renameConnection, setSsh } = workspace;
  return {
    ...connectionPreviews(workspace),
    connections: async () => connections(),
    parseConnection: async (input, engine) => {
      validateDemoPastedSecurity(input, engine);
      return unsupported();
    },
    testConnection: unavailableNewConnection,
    addConnection: unavailableNewConnection,
    setConnectionSettings: async (target, settings) => editConnection(target, (current) => {
      const validated = validateDemoSettings(current.engine, current.security, settings);
      const security = current.security && validated
        ? { ...current.security, settings: validated, effective_mode: validated.mode ?? current.security.default_mode }
        : current.security;
      return { ...current, environment: settings.environment, security };
    }),
    testConnectionSettings: () => desktopOnly(t("ui.connection_settings.test")),
    removeConnection: async (target) => removeConnection(target),
    renameConnection: async (target, next) => renameConnection(target, next),
    validatePasswordTarget: async (target) => requirePasswordAuth(savedConnection(target)),
    setPassword: async (target, password) => editConnection(target, (current) => {
      requirePasswordAuth(current);
      if (!password) throw { code: "invalid_input", message: t("ui.demo_api.password_empty"), hint: null };
      return { ...current, has_secret: true };
    }),
    setSsh: async (target, ssh) => setSsh(target, ssh),
    testSsh: () => desktopOnly(t("ui.demo_api.test_ssh")),
    setQueryLog: async (target, path) => editConnection(target, (current) => ({ ...current, query_log: path })),
  };
}
