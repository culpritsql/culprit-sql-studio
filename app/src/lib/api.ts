import type { WarehousesApi } from "./api/warehouses";
import type { ConnectionsApi } from "./api/connections";
import type { DiscoveryApi } from "./api/discovery";
import type { AuthenticationApi } from "./api/authentication";
import type { ReportsApi } from "./api/reports";
import type { PlansApi } from "./api/plans";
import type { ActivityApi } from "./api/activity";
import type { TimelineApi } from "./api/timeline";
import type { EditorApi } from "./api/editor";
import type { FilesApi } from "./api/files";
import type { ApprovalsApi } from "./api/approvals";
import type { UpdatesApi } from "./api/updates";
import type { LocalizationApi } from "./api/localization";
export type { UpdateInfo, UpdateProgress } from "./api/updates";
export type { ScreenArea } from "./api/files";
import { lazyResource } from "./requests";
import type { Error as BackendError } from "../gen/Error";

export type ApiError = BackendError & { native_detail?: never };

export type DesktopWireError = BackendError & { native_detail?: string };

/** An immediate desktop failure, separate from the error shape retained by the application. */
export class DesktopError {
  readonly #nativeDetail: string;

  constructor(readonly error: ApiError, nativeDetail: string) {
    this.#nativeDetail = nativeDetail;
  }

  get nativeDetail(): string {
    return this.#nativeDetail;
  }
}

export function desktopRejection(value: unknown, detail?: unknown): unknown {
  return typeof detail === "string" && isErrorReply(value) ? new DesktopError(errorMessage(value), detail) : value;
}

export function operationError(value: unknown): { error: ApiError; nativeDetail?: string } {
  return value instanceof DesktopError ? value : { error: errorMessage(value) };
}

export interface Api extends WarehousesApi, ConnectionsApi, DiscoveryApi, AuthenticationApi, ReportsApi, PlansApi, ActivityApi, TimelineApi, EditorApi, FilesApi, ApprovalsApi, UpdatesApi, LocalizationApi {
  readonly kind: "desktop" | "demo" | "archive-web";
}

function isErrorReply(value: unknown): value is DesktopWireError {
  return typeof value === "object" && value !== null && "message" in value && "code" in value;
}

export function errorMessage(value: unknown): ApiError {
  if (value instanceof DesktopError) return value.error;
  if (isErrorReply(value)) {
    const { code, message, hint, detail } = value;
    return detail === undefined ? { code, message, hint } : { code, message, hint, detail };
  }
  if (value instanceof Error) return { code: "internal", message: value.message, hint: null };
  return { code: "internal", message: String(value), hint: null };
}

export function isDesktop(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isArchiveWeb(): boolean {
  if (typeof document !== "undefined" && document.documentElement?.dataset?.culpritArchiveWeb === "true") {
    return true;
  }
  return (
    typeof window !== "undefined" &&
    "__CULPRIT_ARCHIVE_WEB__" in window &&
    Boolean((window as { __CULPRIT_ARCHIVE_WEB__?: unknown }).__CULPRIT_ARCHIVE_WEB__)
  );
}

const loadApi = lazyResource<Api>(() =>
  isDesktop()
    ? import("./api/desktop").then((m) => m.desktopApi())
    : isArchiveWeb()
      ? import("./api/archive-web").then((m) => m.archiveWebApi())
      : import("./demo-api").then((m) => m.demoApi()),
);
let languageApplication: Promise<void> = Promise.resolve();

/** Apply choices in order; every subsequent API read waits for the latest choice. */
export function applyApiLanguage(code: string): Promise<void> {
  languageApplication = languageApplication.catch(() => {}).then(async () => {
    const client = await loadApi();
    await client.setLanguage(code);
  });
  return languageApplication;
}

/** A retired read must not start an operation after waiting for module or language loading. */
export async function api(signal?: AbortSignal): Promise<Api> {
  signal?.throwIfAborted();
  const client = await loadApi();
  for (;;) {
    const applying = languageApplication;
    await applying;
    signal?.throwIfAborted();
    if (applying === languageApplication) return client;
  }
}

export async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    // The async clipboard refuses when the document isn't focused; the older copy command works within the click.
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.cssText = "position:fixed;top:-1000px;opacity:0";
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    if (!copied) throw e;
  }
}
