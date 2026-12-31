import { serverLogFailures } from "../server-log-failures";

export const failures = serverLogFailures((fact) =>
  fact.engine === "yugabyte" && fact.fact.kind === "log-failures" ? fact.fact.data : null);
