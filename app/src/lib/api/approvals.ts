import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";
import type { AgentAccess } from "../../gen/AgentAccess";
import type { ApprovalRequest } from "../../gen/ApprovalRequest";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { Invoke } from "../owned-requests";

export interface ApprovalsApi extends ApprovalQueueApi {
  setAgentAccess(target: SavedConnectionTarget, access: AgentAccess): Promise<ConnectionInfo>;
}

export interface ApprovalQueueApi {
  pendingApprovals(): Promise<ApprovalRequest[]>;
  decideApproval(id: string, hash: string, approved: boolean): Promise<void>;
}

export function desktopApprovals(invoke: Invoke): ApprovalsApi {
  return {
    setAgentAccess: (connection, access) => invoke("set_agent_access", { target: savedConnectionTarget(connection), access }),
    pendingApprovals: () => invoke("pending_approvals"),
    decideApproval: (id, hash, approved) => invoke("decide_approval", { id, hash, approved }),
  };
}
