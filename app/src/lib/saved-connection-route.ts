import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { admitEngine } from "./engines";
import { getState } from "./store";

/** The saved inputs a settings draft was based on. Scan metadata does not change the route. */
export function savedConnectionRouteKey(connection: ConnectionInfo): string {
  const { name, preference_scope, engine, host, port, database, user, auth, has_secret, environment, ssh, security } = connection;
  return JSON.stringify([name, preference_scope, engine, host, port, database, user, auth, has_secret, environment, ssh, security]);
}

export function isSavedConnectionRouteCurrent(connection: ConnectionInfo): boolean {
  const latest = getState().connections.find((candidate) => candidate.name === connection.name);
  return !!latest && admitEngine(latest.engine) !== undefined
    && savedConnectionRouteKey(latest) === savedConnectionRouteKey(connection);
}
