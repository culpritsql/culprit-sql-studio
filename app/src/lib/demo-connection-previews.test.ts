import { expect, test } from "bun:test";
import type { ConnectionReview } from "../gen/ConnectionReview";
import type { ImportSelection } from "../gen/ImportSelection";
import { demoConnectionPreview } from "./demo-connection-previews";

const review: ConnectionReview = {
  engine: "postgres", host: "db.example.test", port: null, database: "orders", user: "reader", auth: "password",
  tls_mode: { kind: "default", id: "verify-full", label_key: "ui.connection_security.mode.verify_identity", local: false },
  default_port: 5432, certificate_hostname: null, trust_server_certificate: null, application_intent: null,
  bundled_rds_ca: false, weaker_than_default: false, ca_certificate: null, ca_extends_default_roots: false, source_tls_not_imported: false,
};

const candidate = () => ({ review: structuredClone(review), saved_as: null, candidate_id: "" });
const choice = (candidate_id: string, alias: string): ImportSelection => ({ candidate_id, alias, environment: "development" });

test("mutating a published row does not change what its candidate ID saves", () => {
  const preview = demoConnectionPreview("import", () => "Preview changed");
  const source = candidate();
  const [published] = preview.publish([source]);
  source.review.host = "source.example.test";
  published!.review.host = "published.example.test";
  if (published!.review.tls_mode.kind === "default") published!.review.tls_mode.id = "prefer";
  const [saved] = preview.save([choice(published!.candidate_id, "orders")], []);
  expect(saved).toMatchObject({ host: "db.example.test", security: { effective_mode: "verify-full", settings: { mode: null } } });
});

test("discovery stores the reviewed default mode as an explicit setting", () => {
  const preview = demoConnectionPreview("discovery", () => "Preview changed");
  const [published] = preview.publish([candidate()]);
  const [saved] = preview.save([choice(published!.candidate_id, "orders")], []);
  expect(saved?.security?.settings.mode).toBe("verify-full");
});

test("a refused demo batch leaves every ID usable and a successful batch consumes them", () => {
  const preview = demoConnectionPreview("import", () => "Preview changed");
  const [existing] = preview.save(preview.publish([candidate()]).map((row) => choice(row.candidate_id, "existing")), []);
  const [first, second] = preview.publish([candidate(), candidate()]);
  const batch = (secondAlias: string) => [choice(first!.candidate_id, "orders"), choice(second!.candidate_id, secondAlias)];
  for (const invalidAlias of ["", ".hidden", "bad/name", "a".repeat(65)]) {
    expect(() => preview.save(batch(invalidAlias), [existing!])).toThrow();
  }
  for (const collision of ["existing", "orders"]) {
    expect(() => preview.save(batch(collision), [existing!])).toThrow();
  }
  expect(preview.save(batch("line-items"), [existing!]).map((saved) => saved.name)).toEqual(["orders", "line-items"]);
  expect(() => preview.save(batch("line-items"), [])).toThrow();
});
