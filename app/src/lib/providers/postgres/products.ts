import { product } from "../product";

function presentation(icon: URL) {
  return product(icon, (languages) => languages.PostgreSQL, { defaultSchema: "public" });
}

export const postgres = presentation(new URL("../../../../../assets/providers/postgres.svg", import.meta.url));
export const timescale = presentation(new URL("../../../../../assets/providers/timescale.svg", import.meta.url));
