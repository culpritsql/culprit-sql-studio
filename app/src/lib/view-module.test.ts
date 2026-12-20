import { expect, test } from "bun:test";
import { viewModule } from "./view-module";

const screen = { default: () => null };

test("preload, mount and remount share the same import and completed component", async () => {
  const request = Promise.withResolvers<typeof screen>();
  let imports = 0;
  const source = viewModule(() => {
    imports++;
    return request.promise;
  });
  expect(source.read().status).toBe("idle");
  source.preload();
  const updates: string[] = [];
  const leave = source.subscribe(() => updates.push(source.read().status));
  source.preload();
  expect(source.read().status).toBe("loading");
  request.resolve(screen);
  await request.promise;
  expect(updates).toEqual(["ready"]);
  leave();

  const ready = source.read();
  expect(ready).toEqual({ status: "ready", View: screen.default });
  const unmount = source.subscribe(() => updates.push(source.read().status));
  source.retry();
  expect(source.read()).toBe(ready);
  expect(imports).toBe(1);
  expect(updates).toEqual(["ready"]);
  unmount();
});

test("a reader can leave during an import without retiring another reader's view", async () => {
  const request = Promise.withResolvers<typeof screen>();
  const source = viewModule(() => request.promise);
  const closed: string[] = [];
  const current: string[] = [];
  const leave = source.subscribe(() => closed.push(source.read().status));
  const unmount = source.subscribe(() => current.push(source.read().status));
  leave();
  request.resolve(screen);
  await request.promise;
  expect(closed).toEqual(["loading"]);
  expect(current).toEqual(["ready"]);
  unmount();
});

test("a failed preload is recoverable and repeated retries share one replacement", async () => {
  const initial = Promise.withResolvers<typeof screen>();
  const replacement = Promise.withResolvers<typeof screen>();
  let imports = 0;
  const source = viewModule(() => ++imports === 1 ? initial.promise : replacement.promise);
  source.preload();
  initial.reject(new Error("download failed"));
  await expect(initial.promise).rejects.toThrow("download failed");

  const updates: string[] = [];
  const leave = source.subscribe(() => updates.push(source.read().status));
  expect(source.read().status).toBe("unavailable");
  source.retry();
  source.retry();
  expect(imports).toBe(2);
  expect(updates).toEqual(["loading"]);
  replacement.resolve(screen);
  await replacement.promise;
  expect(updates).toEqual(["loading", "ready"]);
  leave();
});
