import type { RequestCode } from "../gen/RequestCode";
import { requestCodeIsCut, requestCodeNote, requestCodeText } from "../lib/request-code";
import { CutSqlNote } from "./CutSqlNote";

/** The batch or module of a request without a current statement, marked as such. */
export function RequestCodeDetails({ code }: { code: RequestCode }) {
  const text = requestCodeText(code);
  return text === null ? <p className="muted">{requestCodeNote(code)}</p> : <details>
    <summary>{requestCodeNote(code)}</summary>
    <pre className="observation-statement">{text}</pre>
    <CutSqlNote isCut={requestCodeIsCut(code)} />
  </details>;
}
