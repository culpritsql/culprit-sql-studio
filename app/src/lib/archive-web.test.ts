import { describe, expect, spyOn, test } from "bun:test";
import { archiveWebApi } from "./api/archive-web";

describe("archive web host", () => {
  test("exposes reads, portable plans and local downloads without any desktop adapters or artificial empty lists", async () => {
    const client = await archiveWebApi();
    expect(client.kind).toBe("archive-web");
    for (const name of ["warehouseConnections", "warehouseFleet", "diffPlans", "saveFile"]) {
      expect(name in client).toBe(true);
    }
    for (const name of [
      "connections", "savedQueries", "pendingApprovals", "checkUpdate", "live", "waits", "scan", "latestReport",
      "run", "indexAdvice", "addWarehouseConnection", "removeWarehouseConnection", "warehouseConnectionKinds",
    ]) expect(name in client).toBe(false);
  });

  test("only a valid directory is an observed list, and unsuccessful responses keep their own error", async () => {
    const fetch = spyOn(globalThis, "fetch");
    try {
      const client = await archiveWebApi();
      await client.setLanguage("es");
      fetch.mockResolvedValueOnce(Response.json([]));
      expect(await client.warehouseConnections()).toEqual([]);
      const options = fetch.mock.calls[0]?.[1];
      expect(new Headers(options?.headers).get("x-culprit-lang")).toBe("es");
      for (const body of ["", "{", "null", "{}", "<html/>", "false"]) {
        fetch.mockResolvedValueOnce(new Response(body));
        await expect(client.warehouseConnections()).rejects.toThrow();
      }
      fetch.mockResolvedValueOnce(new Response("<html/>", { status: 502 }));
      await expect(client.warehouseConnections()).rejects.toMatchObject({ code: "internal", message: "HTTP 502" });
      const failure = { code: "permission_denied", message: "No access", hint: null };
      fetch.mockResolvedValueOnce(Response.json(failure, { status: 403 }));
      await expect(client.warehouseConnections()).rejects.toEqual(failure);
      fetch.mockResolvedValueOnce(Response.json(null));
      await expect(client.parsePlan("plan")).rejects.toThrow();
    } finally {
      fetch.mockRestore();
    }
  });

  test("cancelling while the HTTP body is read keeps the cancellation", async () => {
    const fetch = spyOn(globalThis, "fetch");
    try {
      const controller = new AbortController();
      const reason = new DOMException("retired read", "AbortError");
      const response = new Response();
      response.json = async () => {
        controller.abort(reason);
        throw new SyntaxError("body ended early");
      };
      fetch.mockResolvedValueOnce(response);
      const client = await archiveWebApi();
      await expect(client.warehouseConnections(controller.signal)).rejects.toBe(reason);
    } finally {
      fetch.mockRestore();
    }
  });
});
