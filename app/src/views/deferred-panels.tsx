import { deferredPanel, deferredView } from "../components/deferredView";

// Report screens share one pending request and one retry state for each panel.
export const WaitsPanel = deferredPanel(() => import("./ReportWaits"));
export const WhatChanged = deferredPanel(() => import("../components/WhatChanged"), () => <div className="wc" />);
export const QueryProgressPanel = deferredPanel(() => import("../components/QueryProgress"));
export const Deadlocks = deferredView(() => import("./Deadlocks"), () => <div className="empty"><div className="spinner" /></div>);
export const IndexAdvisor = deferredView(() => import("../components/IndexAdvisor"), () => <div className="ia" aria-busy="true" />);
