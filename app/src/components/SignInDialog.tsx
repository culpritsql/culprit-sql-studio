import { Copy, ExternalLink } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { DeviceCodePrompt } from "../gen/DeviceCodePrompt";
import { dialogApi, errorMessage } from "../lib/api";
import type { AuthenticationApi } from "../lib/api/authentication";
import { t } from "../lib/i18n";
import { toast } from "../lib/store";
import { copyAndTell } from "../lib/clipboard";
import { pollResource } from "../lib/use-resource";
import { Dialog } from "./ui/Dialog";
import { Spinner } from "./ui/Spinner";
import "./sign-in-dialog.css";

const SUBSCRIBE_RETRY_MS = 1000;

type SignIn =
  | { status: "closed" }
  | { status: "code"; client: AuthenticationApi; prompt: DeviceCodePrompt; until: number }
  | { status: "failed"; message: string };

/** The client that delivered a prompt owns it through cancellation or completion. */
function useSignIn() {
  const [dialog, setDialog] = useState<SignIn>({ status: "closed" });
  useEffect(() => pollResource({
    intervalMs: SUBSCRIBE_RETRY_MS,
    load: async (_, signal) => {
      const client = await dialogApi(signal);
      signal.throwIfAborted();
      const off = await client.onSignIn((event) => {
        if (signal.aborted) return;
        if (event.state === "code") {
          setDialog({ status: "code", client, prompt: event.prompt, until: Date.now() + event.prompt.expires_in_secs * 1000 });
        } else if (event.state === "done") {
          setDialog({ status: "closed" });
          toast(t("ui.sign_in_dialog.signed_in"));
        } else {
          setDialog((d) => (d.status === "code" ? { status: "failed", message: event.message } : d));
        }
      });
      if (signal.aborted) off();
      else signal.addEventListener("abort", off, { once: true });
    },
    // Retry once. A rejected native subscription gives us no handle to release its callback.
    classify: (error, first) => first ? null : errorMessage(error),
    publish: (result) => {
      if (result.status === "ready") return "stop";
      if (!result.error) return "repeat";
      toast(result.error.message);
      return "stop";
    },
  }), []);

  const close = () => {
    setDialog({ status: "closed" });
    if (dialog.status === "code") {
      void dialog.client.cancelSignIn().catch((error) => toast(errorMessage(error).message));
    }
  };
  return { dialog, close };
}

function remaining(until: number): string {
  const seconds = Math.max(0, Math.round((until - Date.now()) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

/** Microsoft Entra ID device-code sign-in, shown when a connection needs a token and the Azure CLI can't provide one. */
export function SignInDialog() {
  const { dialog, close } = useSignIn();
  const [, tick] = useState(0);
  const action = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (dialog.status !== "code") return;
    const timer = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(timer);
  }, [dialog.status]);

  if (dialog.status === "closed") return null;

  if (dialog.status === "failed") {
    return (
      <Dialog title={t("ui.sign_in_dialog.title")} size="sm" onClose={close} initialFocus={action}
        footer={<button type="button" className="btn" ref={action} onClick={close}>{t("ui.common.close")}</button>}>
        <p>{dialog.message}</p>
      </Dialog>
    );
  }
  const site = dialog.prompt.verification_uri.replace("https://", "");
  const openPage = () => dialog.client.openSignInPage().catch((error) => toast(errorMessage(error).message));
  return (
    <Dialog title={t("ui.sign_in_dialog.title")} size="sm" onClose={close} initialFocus={action}
      footerStart={<span className="sign-in-waiting"><Spinner /> {t("ui.sign_in_dialog.waiting", { time: remaining(dialog.until) })}</span>}
      footer={<>
        <button type="button" className="btn ghost" onClick={close}>{t("ui.common.cancel")}</button>
        <button type="button" className="btn primary" ref={action} onClick={() => void openPage()}>
          <ExternalLink size={13} aria-hidden /> {t("ui.sign_in_dialog.open", { site })}
        </button>
      </>}>
      <p>{t("ui.sign_in_dialog.enter_code")}</p>
      <div className="sign-in-code">
        <span className="sign-in-code-value">{dialog.prompt.user_code}</span>
        <button type="button" className="btn ghost" onClick={() => copyAndTell(dialog.prompt.user_code, t("ui.sign_in_dialog.code_copied"))}>
          <Copy size={13} aria-hidden /> {t("ui.common.copy")}
        </button>
      </div>
    </Dialog>
  );
}
