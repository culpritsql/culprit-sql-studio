import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { desktopRejection } from "./api";
import { observeResource, useResource, type ResourceState } from "./use-resource";

test("disabled reads stay idle and rendering alone never starts a request", () => {
  let starts = 0;
  function Probe({ id }: { id: string | null }) {
    const resource = useResource(id, async () => ++starts);
    return <span>{resource.status}</span>;
  }
  expect(renderToStaticMarkup(<Probe id={null} />)).toBe("<span>idle</span>");
  expect(renderToStaticMarkup(<Probe id="a" />)).toBe("<span>loading</span>");
  expect(starts).toBe(0);
});

test("an effect retired before dispatch never reaches the adapter", async () => {
  let starts = 0;
  const retire = observeResource("a", async () => ++starts, () => { throw new Error("retired result"); });
  retire();
  retire();
  await Promise.resolve();
  expect(starts).toBe(0);
});

test("a replacement cancels its predecessor and ignores its late value or error", async () => {
  for (const fail of [false, true]) {
    const old = Promise.withResolvers<string>();
    const started = Promise.withResolvers<AbortSignal>();
    const done = Promise.withResolvers<void>();
    const updates: ResourceState<string>[] = [];
    const retire = observeResource("old", (_, signal) => {
      started.resolve(signal);
      return old.promise;
    }, (result) => updates.push(result));
    const signal = await started.promise;
    retire();
    expect(signal.aborted).toBe(true);
    const stop = observeResource("new", async (key) => key, (result) => {
      updates.push(result);
      done.resolve();
    });
    await done.promise;
    if (fail) old.reject(new Error("stale"));
    else old.resolve("stale");
    await Promise.resolve();
    expect(updates).toEqual([{ status: "ready", value: "new" }]);
    stop();
  }
});

test("a live failure publishes the public error and a new attempt can succeed", async () => {
  const failure = { code: "unsupported", message: "unsupported", hint: "choose a sample" } as const;
  const failed = Promise.withResolvers<ResourceState<string>>();
  const retire = observeResource("key", () => { throw { ...failure, native_detail: "private" }; }, failed.resolve);
  expect(await failed.promise).toEqual({ status: "error", error: failure });
  retire();
  const retried = Promise.withResolvers<ResourceState<string>>();
  const stop = observeResource("key", async () => "ready", retried.resolve);
  expect(await retried.promise).toEqual({ status: "ready", value: "ready" });
  stop();
});

test("a failure keeps the database's own text only when the desktop sent it for this read", async () => {
  const failure = { code: "query_failed", message: "Object missing", hint: null } as const;
  for (const text of ['relation "orders" does not exist', undefined]) {
    const failed = Promise.withResolvers<ResourceState<string>>();
    const retire = observeResource("key", () => { throw desktopRejection(failure, text); }, failed.resolve);
    expect(await failed.promise).toEqual({ status: "error", error: failure, ...(text && { nativeDetail: text }) });
    retire();
  }
});
