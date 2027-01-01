import { serverLogFailures } from "../server-log-failures";

export const failures = serverLogFailures((fact) =>
  fact.engine === "postgres" && fact.fact.kind === "log-failures" ? fact.fact.data : null);
