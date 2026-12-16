import type { Environment } from "../../gen/Environment";
import { ENVIRONMENT_ORDER, environmentLabel } from "../../lib/environments";

export function EnvironmentPicker({ value, onChange, disabled = false, labelledBy }: { value: Environment; onChange: (value: Environment) => void; disabled?: boolean; labelledBy: string }) {
  return <div className="seg connection-environments" role="radiogroup" aria-labelledby={labelledBy}>
    {ENVIRONMENT_ORDER.map((environment) => <button key={environment} type="button" role="radio" aria-checked={value === environment} className={value === environment ? "on" : ""} disabled={disabled} onClick={() => onChange(environment)}>
      <span className={`env-dot env-${environment}`} aria-hidden />{environmentLabel(environment)}
    </button>)}
  </div>;
}
