import type { AuthKind } from "../gen/AuthKind";
import type { Engine } from "../gen/Engine";
import type { ConnectionSecurityInfo } from "../gen/ConnectionSecurityInfo";
import type { ConnectionSecuritySpec } from "../gen/ConnectionSecuritySpec";
import type { ConnectionSettings } from "../gen/ConnectionSettings";
import { connectionSecurityFacts } from "./engines";
import { certificateAuthorityPath, certificateControls, emptySecurity } from "./connection-security";
import { t } from "./i18n";

const normalize = (value: string) => value.trim().toLowerCase().replace(/[ _-]/g, "");

function modeForValue(facts: ConnectionSecuritySpec, raw: string | null) {
  if (raw === null) return undefined;
  return facts.modes.find((mode) => [mode.value, ...mode.aliases].some((value) => normalize(value) === normalize(raw)));
}

/** Demo metadata uses the provider's generated facts. The desktop resolves this from its saved spec in Rust. */
export function demoSecurityInfo(engine: Engine, host: string, auth: AuthKind, options: Record<string, string> = {}): ConnectionSecurityInfo | undefined {
  const facts = connectionSecurityFacts(engine);
  if (!facts) return undefined;
  const read = (...names: (string | null)[]) => names.flatMap((name) => name ? Object.entries(options).filter(([key]) => normalize(key) === normalize(name)).map(([, value]) => value) : [])[0] ?? null;
  const raw = read(...facts.mode_aliases);
  const mode = modeForValue(facts, raw);
  const requires_verified_tls = auth === "entra" || auth === "aws-iam";
  const local = host === "localhost" || host.endsWith(".localhost") || /^127\./.test(host) || host === "::1";
  const default_mode = !requires_verified_tls && local ? facts.local_default_mode : facts.default_mode;
  return {
    settings: { mode: mode?.value ?? raw, ca_certificate: read(...facts.ca_aliases), trust_server_certificate: ["true", "yes", "1", "on", "mandatory", "strict"].includes((read(facts.trust_certificate_option) ?? "").toLowerCase()), certificate_hostname: read(facts.hostname_option) },
    default_mode, effective_mode: requires_verified_tls && mode && !mode.verifies_identity ? facts.default_mode : mode?.value ?? raw ?? default_mode, requires_verified_tls,
  };
}

export function validateDemoSettings(engine: Engine, info: ConnectionSecurityInfo | undefined, settings: ConnectionSettings) {
  const { security } = settings;
  if (!security) return;
  const ca = certificateAuthorityPath(security.ca_certificate);
  const submitted = { ...security, ca_certificate: ca };
  const facts = connectionSecurityFacts(engine);
  if (!facts) {
    const empty = emptySecurity();
    if (Object.keys(empty).some((key) => submitted[key as keyof typeof empty] !== empty[key as keyof typeof empty])) throw { code: "invalid_input", message: t("core.connection_security.not_applicable"), hint: null };
    return;
  }
  const mode = modeForValue(facts, security.mode ?? info?.default_mode ?? facts.default_mode);
  if (!mode) throw { code: "invalid_input", message: t("core.connection_security.unknown_mode", { mode: security.mode ?? "" }), hint: null };
  const canonical = { ...submitted, mode: security.mode === null ? null : mode.value };
  const controls = certificateControls(facts, info, canonical);
  // Match Rust's has_system_ca_selector for CA-dependent wire policy.
  const systemSelector = ca === "system" && facts.modes.some((option) => option.ca_verifies_certificate);
  if ((ca !== null && (!controls.ca || (systemSelector && !mode.verifies_identity)))
    || (security.certificate_hostname !== null && !controls.hostname)
    || (security.trust_server_certificate && (!mode.allows_trust_certificate || controls.trust === "hidden" || ca !== null))) {
    throw { code: "invalid_input", message: t("core.connection_security.unsupported_certificate_options"), hint: null };
  }
  if (info?.requires_verified_tls && (!mode.verifies_identity || security.trust_server_certificate)) throw { code: "invalid_input", message: t("core.connection_security.verified_required"), hint: null };
  return canonical;
}
