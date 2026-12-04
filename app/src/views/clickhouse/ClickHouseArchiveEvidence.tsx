import type { WindowClickHouseCapture } from "../../gen/WindowClickHouseCapture";
import { useState } from "react";
import { ClickHouseExecutionHistory } from "./ClickHouseExecutionHistory";
import { ClickHouseTimeline } from "./ClickHouseTimeline";
import { ClickHouseSections, clickhouseSections, remainingObservations } from "./ClickHouseSections";
import { SourceRecords } from "./ClickHouseHealth";
import { t } from "../../lib/i18n";
import type { WindowTelemetry } from "../../gen/WindowTelemetry";

export function ClickHouseArchiveEvidence({ telemetry }: { telemetry: WindowTelemetry }) {
  const sections = clickhouseSections(telemetry);
  return <>
    <ClickHouseSections sections={sections} />
    {telemetry.clickhouse?.map(capture => <ClickHouseCapture key={capture.original.capture.observation_id} capture={capture} />)}
  </>;
}

function ClickHouseCapture({capture}: {capture: WindowClickHouseCapture}) {
  const [open, setOpen] = useState(false);
  const sections = clickhouseSections(capture);
  return <details className="operational-card" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t("ui.clickhouse.archive", {from:capture.observed_from,until:capture.observed_until})}</summary>
    {open && <>
      {(!capture.read_complete || capture.sources.some(source => !source.complete_scope)) && <p className="muted">{t("ui.clickhouse.partial")}</p>}
      <ClickHouseTimeline rows={capture.observations} sections={sections} />
      <ClickHouseExecutionHistory capture={capture} />
      <SourceRecords rows={remainingObservations(capture.observations, sections)} target={null} />
    </>}
  </details>;
}
