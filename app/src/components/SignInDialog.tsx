import { Copy, ExternalLink } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { DeviceCodePrompt } from "../gen/DeviceCodePrompt";
import { api, errorMessage } from "../lib/api";
import { t } from "../lib/i18n";
import { toast } from "../lib/store";
import { copyAndTell } from "../lib/clipboard";
import { Dialog } from "./ui/Dialog";
import { Spinner } from "./ui/Spinner";
import "./sign-in-dialog.css";

type SignIn = { status: "closed" } | { status: "code"; prompt: DeviceCodePrompt; until: number } | { status: "failed"; message: string };

function remaining(until: number): string {
  const seconds = Math.max(0, Math.round((until - Date.now()) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

/** Microsoft Entra ID device-code sign-in, shown when a connection needs a token and the Azure CLI can't provide one. */
export function SignInDialog() {
  const [dialog, setDialog] = useState<SignIn>({ status: "closed" });
  const [, tick] = useState(0);
  const action = useRef<HTMLButtonElement>(null);

  const close = () => {
    setDialog({ status: "closed" });
    if (dialog.status === "code") {
      api().then((client) => client.cancelSignIn()).catch((error) => toast(errorMessage(error).message));
    }
  };
  useEffect(() => {
    let unsubscribe: (() => void) | undefined;
    let gone = false;
    api()
      .then((client) =>
        client.onSignIn((event) => {
          if (gone) return;
          if (event.state === "code") setDialog({ status: "code", prompt: event.prompt, until: Date.now() + event.prompt.expires_in_secs * 1000 });
          if (event.state === "done") {
            setDialog({ status: "closed" });
            toast(t("ui.sign_in_dialog.signed_in"));
          }
          if (event.state === "failed") setDialog((d) => (d.status === "code" ? { status: "failed", message: event.message } : d));
        }),
      )
      .then((off) => {
        if (gone) off();
        else unsubscribe = off;
      })
      .catch((error) => { if (!gone) toast(errorMessage(error).message); });
    return () => {
      gone = true;
      unsubscribe?.();
    };
  }, []);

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
  const openPage = () => api().then((client) => client.openSignInPage()).catch((error) => toast(errorMessage(error).message));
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
