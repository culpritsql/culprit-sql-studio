import { Database } from "lucide-react";
import type { Engine } from "../gen/Engine";
import type { Environment } from "../gen/Environment";
import { databaseProduct, engineLabel, serverName } from "../lib/engines";
import { engineUi } from "../views/engine-registry";

/**
 * The database engine's logo, with the environment as a dot on its corner (production stays unmistakable).
 * MariaDB rides on the MySQL engine; once a scan has named the
 * server (`product`), it gets its own badge.
 */
export function EngineBadge({
  engine,
  environment,
  product,
  size = "sm",
}: {
  engine: Engine;
  environment?: Environment;
  product?: string | null;
  size?: "sm" | "md";
}) {
  const brand = databaseProduct(engine, product);
  const ui = engineUi(engine);
  const label = ui ? serverName(engine, product) : engineLabel(engine);
  const logo = ui?.productLogos?.[brand] ?? ui?.logo;
  const title = environment ? `${label} · ${environment}` : label;
  return (
    <span className={`engine-badge engine-${logo ? brand : "neutral"} size-${size}`} title={title} role="img" aria-label={title}>
      {logo
        ? <img src={logo} width={size === "md" ? 28 : 22} height={size === "md" ? 28 : 22} alt="" aria-hidden="true" draggable={false} />
        : <Database size={size === "md" ? 24 : 18} aria-hidden="true" />}
      {environment && <span className={`engine-env env-${environment}`} />}
    </span>
  );
}
