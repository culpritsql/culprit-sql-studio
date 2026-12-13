import type { DatabaseProduct } from "../gen/DatabaseProduct";
import type { Engine } from "../gen/Engine";
import { admitEngine, databaseProduct } from "./engines";
import type { ProductUi } from "./providers/product";
import * as installed from "./providers/products";

const products: Readonly<Partial<Record<DatabaseProduct, ProductUi>>> = installed;

// Only the generated product list can associate a presentation with a provider.
function presentation(engine: Engine, product: DatabaseProduct): ProductUi | undefined {
  if (!admitEngine(engine)?.products.some(({ id }) => id === product)) return undefined;
  return Object.hasOwn(products, product) ? products[product] : undefined;
}

export function productUi(engine: Engine, product?: string | null): ProductUi | undefined {
  return presentation(engine, databaseProduct(engine, product));
}

export function engineBadgeLogo(engine: Engine, product: DatabaseProduct): string | undefined {
  return presentation(engine, product)?.logo;
}
