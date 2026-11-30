import { describe, expect, test } from "bun:test";
import { archiveWebApi } from "./api/archive-web";

describe("archiveWebApi fail-closed boundary", () => {
  test("never leaks demo data for non-archive Api methods", async () => {
    const client = await archiveWebApi();
    expect(client.kind).toBe("archive-web");
    expect(await client.connections()).toEqual([]);
    expect(await client.savedQueries()).toEqual([]);
    expect(await client.pendingApprovals()).toEqual([]);
    expect(await client.checkUpdate()).toBeNull();

    for (const attempt of [
      () => client.latestReport("postgres-demo", null, null),
      () => client.live("postgres-demo"),
      () => client.waits("postgres-demo", null),
      () => client.run("postgres-demo", "SELECT 1", 10, false),
      () => client.scan("postgres-demo", null, null),
      () => client.indexAdvice("postgres-demo", "id"),
    ]) {
      await expect(attempt()).rejects.toMatchObject({ code: "permission_denied" });
    }
  });
});
