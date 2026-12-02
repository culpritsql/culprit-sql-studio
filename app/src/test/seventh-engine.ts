import type { Engine } from "../gen/Engine";
import engines from "../gen/engines.json" with { type: "json" };

export const seventh = "seventh" as Engine;

export function installSeventhProfile() {
  Object.assign(engines, { [seventh]: {
    label: "Seventh",
    products: [{ id: seventh, label: "Seventh product", prefix: null }],
  } });
  return () => Reflect.deleteProperty(engines, seventh);
}

export function withSeventhProfile(test: () => void) {
  const remove = installSeventhProfile();
  try {
    test();
  } finally {
    remove();
  }
}
