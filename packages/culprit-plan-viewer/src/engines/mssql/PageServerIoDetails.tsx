import { ChevronRight } from "lucide-react";
import { Fragment } from "react";
import { useViewer } from "../../host.js";
import type { PlanOperatorView } from "../../types.js";

const MAX_PAGE_SERVER_METRICS = 4;
const MAX_PAGE_SERVER_LIMITATIONS = 2;

export function PageServerIoDetails({ operator }: { operator: PlanOperatorView | null }) {
  const { t } = useViewer();
  const view = operator?.page_server_io;
  if (!view) return null;
  return (
    <details className="nd-all nd-page-server">
      <summary>
        <ChevronRight size={13} className="chev" aria-hidden="true" /> {t("view.plan_page_server_io.title")}
      </summary>
      <div className="nd-card nd-page-server-body">
        <dl>
          {view.metrics.slice(0, MAX_PAGE_SERVER_METRICS).map((metric) => (
            <Fragment key={metric.key || metric.label}>
              <dt>{metric.label}</dt>
              <dd>{metric.text ?? t("view.plan_page_server_io.unknown")}</dd>
            </Fragment>
          ))}
        </dl>
        {view.limitations.slice(0, MAX_PAGE_SERVER_LIMITATIONS).map((limitation) => (
          <p className="nd-page-server-limit muted" key={limitation}>
            {limitation}
          </p>
        ))}
      </div>
    </details>
  );
}
