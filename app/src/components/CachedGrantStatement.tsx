import { engineUi, type StatementGrantProps } from "../views/engine-registry";

export function CachedGrantStatement(props: StatementGrantProps) {
  const Panel = engineUi(props.snapshot.server.engine)?.views.StatementGrantPanel;
  return Panel ? <Panel {...props} /> : null;
}
