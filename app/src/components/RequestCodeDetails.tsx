import type { RequestCode } from "../gen/RequestCode";
import { requestCodeLabel, requestCodeText } from "../lib/request-code";

/** The batch or module of a request without a current statement, marked as such. */
export function RequestCodeDetails({ code }: { code: RequestCode }) {
  const text = requestCodeText(code);
  return text === null ? <p className="muted">{requestCodeLabel(code)}</p> : <details>
    <summary>{requestCodeLabel(code)}</summary>
    <pre className="observation-statement">{text}</pre>
  </details>;
}
