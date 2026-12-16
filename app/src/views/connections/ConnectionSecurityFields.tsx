import { FolderOpen, ShieldCheck, ShieldOff } from "lucide-react";
import { useEffect, useId, useRef, type RefObject } from "react";
import type { Engine } from "../../gen/Engine";
import type { ConnectionSecurity } from "../../gen/ConnectionSecurity";
import type { ConnectionSecurityInfo } from "../../gen/ConnectionSecurityInfo";
import { api, errorMessage, type ApiError } from "../../lib/api";
import { connectFacts, connectionSecurityFacts, engineLabel } from "../../lib/engines";
import { certificateControls } from "../../lib/connection-security";
import { key, t } from "../../lib/i18n";
import { LatestRequest } from "../../lib/requests";
import { productUi } from "../../lib/product-ui";
import "./connection-settings.css";

const SOURCE_KEYS = {
  default: key("ui.connection_security.provider_default"),
  from_string: key("ui.connection_security.from_string"),
  saved: key("ui.connection_security.saved"),
  custom: key("ui.connection_security.custom"),
};

const SUMMARY_KEYS = {
  may_be_unencrypted: key("ui.connection_security.may_be_unencrypted"),
  unencrypted: key("ui.connection_security.unencrypted"),
  verify_identity: key("ui.connection_security.verify_identity"),
  encryption_only: key("ui.connection_security.encryption_only"),
};

type Props = {
  engine: Engine;
  info?: ConnectionSecurityInfo | null;
  value: ConnectionSecurity;
  source: "default" | "from_string" | "saved" | "custom";
  disabled?: boolean;
  modeRef?: RefObject<HTMLSelectElement | null>;
  onChange: (settings: ConnectionSecurity) => void;
  onError: (error: ApiError) => void;
};

export function ConnectionSecurityFields({ engine, info, value, source, disabled = false, modeRef, onChange, onError }: Props) {
  const id = useId();
  const choosing = useRef(new LatestRequest());
  useEffect(() => () => choosing.current.invalidate(), []);
  const facts = connectionSecurityFacts(engine);
  if (!facts) return connectFacts(engine).file
    ? <div className="connection-file-security"><ShieldCheck size={17} aria-hidden />{t(productUi(engine)?.fileSecurityNotice ?? key("ui.connection_security.local_file"), { engine: engineLabel(engine) })}</div>
    : null;
  const { mode, ca, hostname, trust } = certificateControls(facts, info, value);
  const defaultMode = facts.modes.find((mode) => mode.value === (info?.default_mode ?? facts.default_mode));
  const requiresVerification = info?.requires_verified_tls ?? false;
  const trustServerCertificate = trust === "editable" && value.trust_server_certificate;
  const caution = mode?.allows_plaintext || trustServerCertificate;
  const summary = mode?.allows_plaintext
    ? mode.certificate_options ? "may_be_unencrypted" : "unencrypted"
    : mode?.verifies_identity && !trustServerCertificate ? "verify_identity" : "encryption_only";
  const update = (changes: Partial<ConnectionSecurity>) => {
    choosing.current.invalidate();
    onChange({ ...value, ...changes });
  };
  const choose = async () => {
    const owns = choosing.current.start();
    try {
      const chosen = await (await api()).chooseCaCertificate();
      if (owns() && chosen) onChange({ ...value, ca_certificate: chosen });
    } catch (error) { if (owns()) onError(errorMessage(error)); }
  };
  // One row: the shield, the mode and what it amounts to. The mode's description shows only when it may send plaintext.
  return <section className={`connection-security${caution ? " caution" : ""}`} aria-label={t("ui.connection_security.title")}>
    <div className="connection-security-row">
      {caution ? <ShieldOff size={16} aria-hidden /> : <ShieldCheck size={16} aria-hidden />}
      <label htmlFor={`${id}-mode`} title={mode ? `${facts.mode_option}=${mode.value}` : undefined}>{t("ui.connection_security.tls_mode")}</label>
      <select ref={modeRef} id={`${id}-mode`} value={value.mode ?? ""} disabled={disabled} aria-describedby={`${id}-source`} onChange={(event) => {
        const selectedMode = event.target.value || null;
        const next = certificateControls(facts, info, { mode: selectedMode });
        update({ mode: selectedMode, trust_server_certificate: selectedMode !== null && next.trust === "editable" && trustServerCertificate });
      }}>
        <option value="">{t("ui.connection_security.default", { mode: defaultMode ? t(defaultMode.label) : "" })}</option>
        {value.mode && !mode && <option value={value.mode} disabled>{t("ui.connection_security.unknown", { mode: value.mode })}</option>}
        {facts.modes.map((mode) => <option key={mode.value} value={mode.value} disabled={requiresVerification && !mode.verifies_identity}>{t(mode.label)}</option>)}
      </select>
      <span className="connection-security-summary">{t(SUMMARY_KEYS[summary])}</span>
    </div>
    <div className="connection-security-body">
      {mode?.allows_plaintext && <p className="connection-security-description caution">{t(mode.description)}</p>}
      {ca && mode?.ca_verifies_certificate && value.ca_certificate && <p className="connection-security-hint">{t("ui.connection_security.verifies_ca")}</p>}
      <p id={`${id}-source`} className="connection-security-source">{t(SOURCE_KEYS[value.mode === null && source !== "custom" ? "default" : source])}</p>
      {requiresVerification && <p className="connection-security-auth">{t("ui.connection_security.required")}</p>}
      {(ca || hostname || trust !== "hidden") && <details className="connection-certificate-options">
        <summary>{t("ui.connection_security.certificate_options")}</summary>
        <div className="connection-certificate-fields">
          {ca && <>
            <label htmlFor={`${id}-ca`}>{t("ui.connection_security.ca_certificate")}</label>
            <div className="connection-certificate-file"><input id={`${id}-ca`} aria-describedby={facts.ca_is_exclusive ? undefined : `${id}-ca-trust`} value={value.ca_certificate ?? ""} placeholder={t("ui.connection_security.system_trust")} spellCheck={false} disabled={disabled} onChange={(event) => update({ ca_certificate: event.target.value || null })} />
              <button type="button" className="btn" onClick={choose} disabled={disabled}><FolderOpen size={13} aria-hidden />{t("ui.connection_security.choose_file")}</button>
            </div>
            {!facts.ca_is_exclusive && <p id={`${id}-ca-trust`} className="connection-security-hint">{t("ui.connection_security.ca_extends_default_roots")}</p>}
          </>}
          {trust !== "hidden" && <div className="connection-certificate-trust">
            <label><input type="checkbox" checked={trustServerCertificate} disabled={disabled || trust === "disabled"} onChange={(event) => update({ trust_server_certificate: event.target.checked })} />{t("ui.connection_security.trust")}</label>
            <p className="connection-security-hint">{trustServerCertificate ? t("ui.connection_security.trust_warning") : t("ui.connection_security.trust_hint")}</p>
          </div>}
          {hostname && <div><label htmlFor={`${id}-hostname`}>{t("ui.connection_security.hostname")}</label>
            <input id={`${id}-hostname`} value={value.certificate_hostname ?? ""} placeholder={t("ui.connection_security.hostname_hint")} spellCheck={false} disabled={disabled} onChange={(event) => update({ certificate_hostname: event.target.value || null })} />
          </div>}
        </div>
      </details>}
    </div>
  </section>;
}
