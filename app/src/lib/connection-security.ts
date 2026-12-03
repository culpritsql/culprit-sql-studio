import type { ConnectionSecurity } from "../gen/ConnectionSecurity";
import type { ConnectionSecurityInfo } from "../gen/ConnectionSecurityInfo";
import type { ConnectionSecuritySpec } from "../gen/ConnectionSecuritySpec";

export function emptySecurity(): ConnectionSecurity {
  return { mode: null, ca_certificate: null, trust_server_certificate: false, certificate_hostname: null };
}

/** Token sign-in can retain a stricter saved policy, and never exposes a weaker effective policy. */
export function securityDraft(info: ConnectionSecurityInfo | null | undefined, facts: ConnectionSecuritySpec | null): ConnectionSecurity {
  if (!facts) return emptySecurity();
  const settings = { ...(info?.settings ?? emptySecurity()) };
  const mode = securityMode(facts, info, settings);
  if (info?.requires_verified_tls && settings.mode && !mode?.verifies_identity) settings.mode = info.effective_mode;
  if (certificateControls(facts, info, settings).trust !== "editable") settings.trust_server_certificate = false;
  return settings;
}

export function securityMode(facts: ConnectionSecuritySpec, info: ConnectionSecurityInfo | null | undefined, settings: Pick<ConnectionSecurity, "mode">) {
  const value = settings.mode ?? info?.default_mode ?? facts.default_mode;
  return facts.modes.find((mode) => mode.value === value);
}

/** A collapsed disclosure still owns its fields. A mode can hide them or disable the trust override. */
export function certificateControls(facts: ConnectionSecuritySpec, info: ConnectionSecurityInfo | null | undefined, settings: Pick<ConnectionSecurity, "mode">) {
  const mode = securityMode(facts, info, settings);
  const certificates = mode?.certificate_options ?? false;
  const ca = certificates && Boolean(mode?.uses_ca);
  const hostname = certificates && Boolean(facts.hostname_option);
  const trust = !certificates || !facts.trust_certificate_option ? "hidden"
    : mode?.allows_trust_certificate && !info?.requires_verified_tls ? "editable" : "disabled";
  return { mode, ca, hostname, trust } as const;
}

export function certificateAuthorityPath(value: string | null): string | null {
  return value?.trim() || null;
}

/** Project the form's current policy onto the command shape, leaving the draft intact. */
export function displayedSecurity(facts: ConnectionSecuritySpec | null, info: ConnectionSecurityInfo | null | undefined, draft: ConnectionSecurity): ConnectionSecurity {
  if (!facts) return emptySecurity();
  const { ca, hostname, trust } = certificateControls(facts, info, draft);
  return {
    mode: draft.mode,
    ca_certificate: ca ? certificateAuthorityPath(draft.ca_certificate) : null,
    certificate_hostname: hostname ? draft.certificate_hostname : null,
    trust_server_certificate: trust === "editable" && draft.trust_server_certificate,
  };
}

export function sameSecurity(a: ConnectionSecurity, b: ConnectionSecurity): boolean {
  return a.mode === b.mode && certificateAuthorityPath(a.ca_certificate) === certificateAuthorityPath(b.ca_certificate)
    && a.trust_server_certificate === b.trust_server_certificate && a.certificate_hostname === b.certificate_hostname;
}
