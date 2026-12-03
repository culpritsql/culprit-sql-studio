import { expect, test } from "bun:test";
import english from "../../../locales/en.json" with { type: "json" };
import { displayedSecurity, emptySecurity, securityDraft, securityMode } from "./connection-security";
import { connectionSecurityFacts, ENGINES } from "./engines";
import { demoSecurityInfo, validateDemoPastedSecurity, validateDemoSettings } from "./demo-security";
import { formatMessage } from "./message-format";

test("Every server provider resolves defaults, imported aliases and cloud-auth restrictions from generated facts", () => {
  for (const engine of ENGINES) {
    const facts = connectionSecurityFacts(engine);
    const info = demoSecurityInfo(engine, "db.example.com", "password");
    if (!facts) { expect(info).toBeUndefined(); continue; }
    expect(info?.effective_mode).toBe(facts.default_mode);
    expect(demoSecurityInfo(engine, "localhost", "password")?.default_mode).toBe(facts.local_default_mode);
    const insecure = facts.modes.find((mode) => mode.allows_plaintext);
    expect(insecure).toBeDefined();
    const imported = demoSecurityInfo(engine, "db.example.com", "password", { [facts.mode_option]: insecure!.value.toLowerCase() });
    expect(imported?.settings.mode).toBe(insecure!.value);
    const cloud = demoSecurityInfo(engine, "db.example.com", "entra", { [facts.mode_option]: insecure!.value });
    const draft = securityDraft(cloud, facts);
    expect(securityMode(facts, cloud, draft)?.verifies_identity).toBe(true);
    expect(() => validateDemoSettings(engine, cloud, { environment: "production", security: imported!.settings })).toThrow();
  }
});

test("A saved unknown TLS option remains visible until the user chooses a supported setting", () => {
  const facts = connectionSecurityFacts("postgres")!;
  const info = demoSecurityInfo("postgres", "db.example.com", "password", { sslmode: "unrecognized" })!;
  const draft = securityDraft(info, facts);
  expect(draft.mode).toBe("unrecognized");
  expect(securityMode(facts, info, draft)).toBeUndefined();
  expect(() => validateDemoSettings("postgres", info, { environment: "production", security: draft })).toThrow();
  expect(securityMode(facts, info, emptySecurity())?.value).toBe("verify-full");
});

test("Imported SQL Server trust flags retain their native boolean meaning", () => {
  for (const value of ["YES", "on", "mandatory", "strict"]) {
    const info = demoSecurityInfo("mssql", "db.example.com", "password", { trustServerCertificate: value });
    expect(info?.settings.trust_server_certificate).toBe(true);
  }
});

test("Strict encryption drafts clear an incompatible trust override without changing saved settings", () => {
  const facts = connectionSecurityFacts("mssql")!;
  const info = demoSecurityInfo("mssql", "db.example.com", "password", { encrypt: "strict", trustServerCertificate: "true" })!;
  expect(securityDraft(info, facts).trust_server_certificate).toBe(false);
  expect(info.settings.trust_server_certificate).toBe(true);
});

test("saved settings without an editable TLS policy cannot carry hidden certificate or trust values", () => {
  const info = demoSecurityInfo("mssql", "db.example.com", "password", {
    encrypt: "mandatory", trustServerCertificate: "true", hostNameInCertificate: "example.test",
  })!;
  expect(info.settings.trust_server_certificate).toBe(true);
  expect(securityDraft(info, null)).toEqual(emptySecurity());
});

test("the projection and demo reject certificate fields a selected mode cannot use", () => {
  for (const engine of ENGINES) {
    const facts = connectionSecurityFacts(engine);
    if (!facts) continue;
    const info = demoSecurityInfo(engine, "db.example.test", "password");
    for (const mode of facts.modes) {
      const draft = { mode: mode.value, ca_certificate: "/tmp/example-ca.pem", certificate_hostname: "example.test", trust_server_certificate: true };
      const projected = displayedSecurity(facts, info, draft);
      expect(projected).toEqual({
        mode: mode.value,
        ca_certificate: mode.uses_ca && mode.certificate_options ? draft.ca_certificate : null,
        certificate_hostname: mode.certificate_options && facts.hostname_option ? draft.certificate_hostname : null,
        trust_server_certificate: Boolean(mode.certificate_options && mode.allows_trust_certificate && facts.trust_certificate_option),
      });
      const validate = (security: typeof projected) => validateDemoSettings(engine, info, { environment: "staging", security });
      if (projected.ca_certificate && projected.trust_server_certificate) {
        expect(() => validate(projected)).toThrow();
        const blankCa = { ...projected, ca_certificate: " \t " };
        expect(validate(blankCa)).toEqual({ ...projected, ca_certificate: null });
        expect(displayedSecurity(facts, info, blankCa)).toEqual({ ...projected, ca_certificate: null });
        expect(() => validate({ ...projected, trust_server_certificate: false })).not.toThrow();
        expect(() => validate({ ...projected, ca_certificate: null })).not.toThrow();
      } else {
        expect(() => validate(projected)).not.toThrow();
      }
      if (!mode.uses_ca) {
        expect(() => validate({ ...projected, ca_certificate: draft.ca_certificate })).toThrow();
      }
    }
  }
});

test("demo settings accept generated aliases and save the canonical mode", () => {
  for (const engine of ENGINES) {
    const facts = connectionSecurityFacts(engine);
    if (!facts) continue;
    const info = demoSecurityInfo(engine, "db.example.test", "password");
    for (const mode of facts.modes) {
      for (const alias of mode.aliases) {
        const security = { ...emptySecurity(), mode: ` ${alias.toUpperCase()} ` };
        expect(validateDemoSettings(engine, info, { environment: "staging", security })?.mode).toBe(mode.value);
      }
    }
  }
});

test.each(["postgres", "yugabyte"] as const)("%s only accepts the system CA selector when verifying the hostname", (engine) => {
  const facts = connectionSecurityFacts(engine)!;
  const info = demoSecurityInfo(engine, "db.example.test", "password");
  for (const mode of facts.modes) {
    const security = { ...emptySecurity(), mode: mode.value, ca_certificate: "system" };
    const validate = () => validateDemoSettings(engine, info, { environment: "staging", security });
    if (mode.value === "verify-full") expect(validate).not.toThrow();
    else expect(validate).toThrow();
  }
});

test("the demo TLS precheck uses the selected provider for pasted property strings", () => {
  const refusal = {
    code: "invalid_input", message: english["core.connection_security.unsupported_certificate_options"],
  };
  const strict = {
    ...refusal,
    hint: formatMessage(english["core.connection_security.trust_override_unsupported_hint"], {
      option: "trustServerCertificate", mode: english["ui.connection_security.mode.strict"],
    }, english._meta),
  };
  const prefer = {
    ...refusal,
    hint: formatMessage(english["core.connection_security.ca_unused_hint"], { option: "sslrootcert" }, english._meta),
  };
  expect(() => validateDemoPastedSecurity(
    "Server=orders.example.test;Password='fixture;sslmode=verify-full';Encrypt=Strict;TrustServerCertificate=True",
    "mssql",
  )).toThrow(expect.objectContaining(strict));
  expect(() => validateDemoPastedSecurity(
    "host=orders.example.test password='fixture;sslmode=verify-full' sslmode=prefer sslrootcert='/tmp/orders CA.pem'",
    "postgres",
  )).toThrow(expect.objectContaining(prefer));
  expect(() => validateDemoPastedSecurity(
    "jdbc:sqlserver://orders.example.test;encrypt=strict;trustServerCertificate=true", "mssql",
  )).toThrow(expect.objectContaining(strict));
  expect(() => validateDemoPastedSecurity(
    "mssql://orders.example.test/orders?encrypt=strict&trustServerCertificate", null,
  )).toThrow(expect.objectContaining(strict));
});

test("the generic structured certificate refusal has no hint", () => {
  const security = { ...emptySecurity(), mode: "verify-full", certificate_hostname: "orders.example.test" };
  expect(() => validateDemoSettings("postgres", undefined, { environment: "development", security })).toThrow(expect.objectContaining({
    code: "invalid_input", message: english["core.connection_security.unsupported_certificate_options"], hint: null,
  }));
});

test("the raw TLS precheck permits compatible options and validates explicit replacements", () => {
  expect(() => validateDemoPastedSecurity("postgres://orders.example.test/orders?sslmode=verify-full&sslrootcert=system", null)).not.toThrow();
  expect(() => validateDemoPastedSecurity("postgres://orders.example.test/orders?sslmode=require&sslrootcert=/tmp/orders-ca.pem", null)).not.toThrow();
  expect(() => validateDemoPastedSecurity("mssql://orders.example.test/orders?encrypt=strict", null)).not.toThrow();
  expect(() => validateDemoPastedSecurity("mssql://orders.example.test/orders?encrypt=true&trustServerCertificate=true", null)).not.toThrow();
  for (const spelling of ["yes", "1", "no", "0", "str-ict", "%20strict%20"]) {
    expect(() => validateDemoPastedSecurity(`mssql://orders.example.test/orders?encrypt=${spelling}&trustServerCertificate=true`, null)).not.toThrow();
  }
  expect(() => validateDemoPastedSecurity("mssql://orders.example.test/orders?encrypt=strict&trustServerCertificate=true", null, {
    environment: "development", security: { ...emptySecurity(), mode: "strict" },
  })).not.toThrow();
});
