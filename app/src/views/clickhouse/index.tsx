import { ClickHouseArchiveEvidence } from "../../components/ClickHouseArchiveEvidence";
import { ArchiveQueryWorkers } from "../archives/ArchiveQueryWorkers";
import type { NativeEngineViews } from "../engine-registry";
import { ClickHouseHealth } from "./ClickHouseHealth";

export const clickhouseViews: NativeEngineViews = {
  HealthLeadPanel: ClickHouseHealth,
  ArchivePanel: ClickHouseArchiveEvidence,
  ArchiveLookupPanel: ArchiveQueryWorkers,
};
