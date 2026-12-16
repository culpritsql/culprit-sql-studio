import { Database } from "lucide-react";
import { createContext, useContext } from "react";
import type { Engine } from "../gen/Engine";
import type { Environment } from "../gen/Environment";
import type { DatabaseProduct } from "../gen/DatabaseProduct";
import { databaseProduct, engineLabel, serverName } from "../lib/engines";
type ResolveLogo = (engine: Engine, product: DatabaseProduct) => string | undefined;
export const EngineBadgeLogo = createContext<ResolveLogo>(() => undefined);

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
  decorative = false,
}: {
  engine: Engine;
  environment?: Environment;
  product?: string | null;
  size?: "sm" | "md";
  /** Beside a name that already says which database it is: hidden from assistive technology, so the row's
   *  accessible name is just its visible text. */
  decorative?: boolean;
}) {
  const brand = databaseProduct(engine, product);
  const logo = useContext(EngineBadgeLogo)(engine, brand);
  const label = logo ? serverName(engine, product) : engineLabel(engine);
  const title = environment ? `${label} · ${environment}` : label;
  return (
    <span className={`engine-badge engine-${logo ? brand : "neutral"} size-${size}`} title={title}
      {...(decorative ? { "aria-hidden": true } : { role: "img", "aria-label": title })}>
      {logo
        ? <img src={logo} width={size === "md" ? 28 : 22} height={size === "md" ? 28 : 22} alt="" aria-hidden="true" draggable={false} />
        : <Database size={size === "md" ? 24 : 18} aria-hidden="true" />}
      {environment && <span className={`engine-env env-${environment}`} />}
    </span>
  );
}
