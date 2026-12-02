import { Component, type ReactNode } from "react";
import { engineFacts, UnsupportedEngineError, unsupportedEngineMessage } from "../lib/engines";

export function EngineRefusal({ engine, children }: { engine: string; children?: ReactNode }) {
  return <div className="empty" role="alert">
    <p>{unsupportedEngineMessage(engine)}</p>
    {children}
  </div>;
}

/** Replacing the failed subtree also unmounts its request and polling owners. */
export class EngineBoundary extends Component<{ children: ReactNode; onDismiss?: () => void; dismissLabel?: string }> {
  state: { engine: string | null } = { engine: null };

  static getDerivedStateFromError(error: unknown) {
    if (!(error instanceof UnsupportedEngineError)) throw error;
    return { engine: error.engine };
  }

  render() {
    const { engine } = this.state;
    return engine === null ? this.props.children : <EngineRefusal engine={engine}>
      {this.props.onDismiss && <button type="button" className="btn" onClick={this.props.onDismiss}>{this.props.dismissLabel}</button>}
    </EngineRefusal>;
  }
}


/** App surfaces backed by a plan use this before handing its tree to the portable viewer. */
export function EngineContent({ engine, children }: { engine: string; children: ReactNode }) {
  engineFacts(engine);
  return children;
}
