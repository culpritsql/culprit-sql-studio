import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { ConnectionReview } from "../gen/ConnectionReview";
import type { ImportSelection } from "../gen/ImportSelection";
import { demoSecurityInfo } from "./demo-security";
import { hostAndPort } from "./format";
import { t } from "./i18n";

type PreviewRow = { candidate_id?: string; review?: ConnectionReview; saved_as: string | null };

export function demoConnectionPreview(source: "import" | "discovery", changed: () => string) {
  const pending = new Map<string, ConnectionReview>();
  const refuse = () => ({ code: "invalid_input", message: changed(), hint: null });
  return {
    publish<T extends PreviewRow>(rows: T[]): T[] {
      pending.clear();
      return rows.map((row) => {
        if (!row.review || row.saved_as) return row;
        const candidate_id = crypto.randomUUID();
        pending.set(candidate_id, structuredClone(row.review));
        return { ...row, review: structuredClone(row.review), candidate_id };
      });
    },
    save(choices: ImportSelection[], existing: readonly ConnectionInfo[]): ConnectionInfo[] {
      const ids = new Set(choices.map(({ candidate_id }) => candidate_id));
      if (ids.size !== choices.length) throw refuse();
      const aliases = new Set(existing.map(({ name }) => name));
      const saved = choices.map(({ candidate_id, alias, environment }) => {
        const review = pending.get(candidate_id);
        if (!review) throw refuse();
        if (!/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/.test(alias)) {
          throw { code: "invalid_input", message: t("engine.store.bad_name", { name: alias }), hint: t("engine.store.bad_name_hint") };
        }
        if (aliases.has(alias)) {
          throw { code: "invalid_input", message: t("engine.connection.name_taken", { name: alias }), hint: t("engine.connection.name_taken_hint") };
        }
        aliases.add(alias);
        const { engine, host, user, auth, database, tls_mode } = review;
        const port = review.port ?? review.default_port ?? null;
        const baseline = demoSecurityInfo(engine, host, auth);
        const security = baseline && tls_mode.kind !== "not_applicable" ? {
          ...baseline, effective_mode: tls_mode.id,
          settings: {
            mode: tls_mode.kind === "explicit" || source === "discovery" ? tls_mode.id : null,
            ca_certificate: review.bundled_rds_ca ? "rds" : review.ca_certificate,
            certificate_hostname: review.certificate_hostname,
            trust_server_certificate: review.trust_server_certificate ?? false,
          },
        } : undefined;
        return {
          name: alias, engine, environment, host, port, user, auth, database, security,
          preference_scope: crypto.randomUUID(), has_secret: false, last_report: null, agent_access: "stats" as const, query_log: null,
          display: `${user ? `${user}@` : ""}${hostAndPort(host, port)}${database ? `/${database}` : ""}`,
        };
      });
      for (const id of ids) pending.delete(id);
      return saved;
    },
  };
}
