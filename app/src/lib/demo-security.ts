import type { AuthKind } from "../gen/AuthKind";
import type { ConnectionSecurity } from "../gen/ConnectionSecurity";
import type { Engine } from "../gen/Engine";
import type { ConnectionSecurityInfo } from "../gen/ConnectionSecurityInfo";
import type { ConnectionSecurityMode } from "../gen/ConnectionSecurityMode";
import type { ConnectionSecuritySpec } from "../gen/ConnectionSecuritySpec";
import type { ConnectionSettings } from "../gen/ConnectionSettings";
import { connectionSecurityFacts, ENGINES, PRODUCTS } from "./engines";
import { certificateAuthorityPath, emptySecurity } from "./connection-security";
import { t } from "./i18n";

const normalize = (value: string) => value.trim().toLowerCase().replace(/[ _-]/g, "");
const rawModeName = (value: string) => value.toLowerCase();

function modeForValue(facts: ConnectionSecuritySpec, raw: string | null, modeName = normalize) {
  if (raw === null) return undefined;
  const name = modeName(raw);
  return facts.modes.find((mode) => [mode.value, ...mode.aliases].some((value) => modeName(value) === name));
}

/** Demo metadata uses the provider's generated facts. The desktop resolves this from its saved spec in Rust. */
export function demoSecurityInfo(engine: Engine, host: string, auth: AuthKind, options: Record<string, string> = {}): ConnectionSecurityInfo | undefined {
  const facts = connectionSecurityFacts(engine);
  if (!facts) return undefined;
  const read = (...names: (string | null)[]) => names.flatMap((name) => name ? Object.entries(options).filter(([key]) => normalize(key) === normalize(name)).map(([, value]) => value) : [])[0] ?? null;
  const raw = read(...facts.mode_aliases);
  const mode = modeForValue(facts, raw, rawModeName);
  const requires_verified_tls = auth === "entra" || auth === "aws-iam";
  const address = host.trim().toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  const local = address === "localhost" || address.endsWith(".localhost") || address.startsWith("/") || /^127\./.test(address) || address === "::1";
  const default_mode = !requires_verified_tls && local ? facts.local_default_mode : facts.default_mode;
  return {
    settings: { mode: mode?.value ?? raw, ca_certificate: read(...facts.ca_aliases), trust_server_certificate: ["true", "yes", "1", "on", "mandatory", "strict"].includes((read(facts.trust_certificate_option) ?? "").toLowerCase()), certificate_hostname: read(facts.hostname_option) },
    default_mode, effective_mode: requires_verified_tls && !mode?.verifies_identity ? facts.default_mode : mode?.value ?? raw ?? default_mode, requires_verified_tls,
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
  validateDemoCertificateOptions(facts, mode, canonical, info?.requires_verified_tls ?? false);
  return canonical;
}

function refuseCertificates(hint: string | null): never {
  throw { code: "invalid_input", message: t("core.connection_security.unsupported_certificate_options"), hint };
}

function validateDemoCertificateOptions(facts: ConnectionSecuritySpec, mode: ConnectionSecurityMode, security: ConnectionSecurity, requiresVerifiedTls: boolean) {
  const { ca_certificate: ca, certificate_hostname: hostname, trust_server_certificate: trust } = security;
  const trustOption = facts.trust_certificate_option;
  if (trust && (!mode.allows_trust_certificate || !trustOption)) {
    refuseCertificates(trustOption ? t("core.connection_security.trust_override_unsupported_hint", { option: trustOption, mode: t(mode.label) }) : null);
  }
  // Match Rust's has_system_ca_selector for CA-dependent wire policy.
  const systemSelector = ca === "system" && facts.modes.some((option) => option.ca_verifies_certificate);
  if (systemSelector && !mode.verifies_identity) {
    refuseCertificates(t("core.connection_security.system_ca_needs_identity_hint", { option: facts.ca_option }));
  }
  if (ca !== null && !mode.uses_ca) {
    refuseCertificates(t("core.connection_security.ca_unused_hint", { option: facts.ca_option }));
  }
  if (ca !== null && trust && trustOption) {
    refuseCertificates(t("core.connection_security.ca_with_trust_override_hint", { option: trustOption }));
  }
  if ((hostname !== null && facts.hostname_option === null)
    || (!mode.certificate_options && (ca !== null || hostname !== null || trust))) {
    refuseCertificates(null);
  }
  if (requiresVerifiedTls && (!mode.verifies_identity || trust)) throw { code: "invalid_input", message: t("core.connection_security.verified_required"), hint: null };
}

/** Read TLS properties only. A successful demo precheck still leaves connection parsing and I/O to desktop. */
export function validateDemoPastedSecurity(input: string, picked: Engine | null, settings?: ConnectionSettings, authOverride?: AuthKind | null): void {
  const route = demoTlsProperties(input.trim(), picked);
  if (!route) return;
  const { engine, host, options } = route;
  const facts = connectionSecurityFacts(engine);
  if (!facts) return;
  const authOption = options.authentication?.toLowerCase() ?? "";
  const auth = authOverride ?? (/active ?directory|entra/.test(authOption) ? "entra" : "password");
  const info = demoSecurityInfo(engine, host, auth, options)!;
  if (settings?.security) {
    validateDemoSettings(engine, info, settings);
    return;
  }
  // The desktop has additional raw spellings. Only reject a policy whose mode the generated facts establish.
  if (info.settings.mode !== null && !modeForValue(facts, info.settings.mode, rawModeName)) return;
  const mode = modeForValue(facts, info.effective_mode, rawModeName);
  if (!mode) return;
  // The raw route preserves a supplied path (including spaces) for the native connector.
  const raw: ConnectionSecurity = {
    ...info.settings,
    ca_certificate: info.settings.ca_certificate || null,
    certificate_hostname: certificateAuthorityPath(info.settings.certificate_hostname),
  };
  validateDemoCertificateOptions(facts, mode, raw, info.requires_verified_tls);
}

function demoTlsProperties(input: string, picked: Engine | null) {
  const address = input.replace(/^jdbc:/i, "");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(address)) {
    const propertiesAt = address === input ? -1 : address.indexOf(";");
    let url: URL;
    try { url = new URL(propertiesAt < 0 ? address : address.slice(0, propertiesAt)); } catch { return; }
    if (!url.hostname) return;
    const scheme = url.protocol.slice(0, -1);
    const engine = ENGINES.find((id) => id === scheme) ?? PRODUCTS.find((product) => product.id === scheme)?.engine ?? picked;
    const options = propertiesAt < 0
      ? readDemoQueryOptions(url.search.slice(1))
      : readDemoProperties(address.slice(propertiesAt + 1).trim(), true);
    if (!engine || !options) return;
    return { engine, host: url.hostname, options };
  }
  if (!picked || !address.includes("=")) return;
  const options = readDemoProperties(address, false) ?? readDemoProperties(address, true);
  if (!options) return;
  const host = options.host ?? options.server ?? options.datasource ?? options.address ?? options.addr ?? options.networkaddress ?? "";
  return { engine: picked, host: host.replace(/^tcp:/i, "").split(",", 1)[0]!, options };
}

function readDemoQueryOptions(query: string): Record<string, string> {
  const pairs = query.replaceAll("+", "%2B").split("&").filter(Boolean).map((pair) => pair.includes("=") ? pair : pair + "=true");
  return Object.fromEntries([...new URLSearchParams(pairs.join("&"))].map(([key, value]) => [normalize(key), value]));
}

function readDemoProperties(input: string, semicolons: boolean): Record<string, string> | undefined {
  const pairs: [string, string][] = [];
  const ado = /\s*;*\s*([\w -]+?)\s*=\s*(?:"((?:[^"]|"")*)"|'((?:[^']|'')*)'|([^"';]*?))\s*(?:;|$)/y;
  const libpq = /\s*([\w-]+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|((?:[^\s;'\\]|\\.)*))(?=\s|$)/y;
  const property = semicolons ? ado : libpq;
  while (property.lastIndex < input.length) {
    const match = property.exec(input);
    if (!match) return;
    const [, key, first, second, third] = match;
    const value = semicolons ? first?.replaceAll('""', '"') ?? second?.replaceAll("''", "'") ?? third! : (first ?? second!).replace(/\\(.)/g, "$1");
    pairs.push([normalize(key!), value]);
  }
  return Object.fromEntries(pairs);
}
