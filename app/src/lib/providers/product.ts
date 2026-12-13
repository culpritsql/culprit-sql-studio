import type { SQLDialect } from "@codemirror/lang-sql";

export type ProductUi = Readonly<{
  logo: string;
  editor: (languages: typeof import("@codemirror/lang-sql")) => SQLDialect;
  defaultSchema?: string;
  fileSecurityNotice?: string;
}>;

// Vite resolves these assets in the browser. Evidence fixtures import them from disk.
export function product(icon: URL, editor: ProductUi["editor"], options?: Pick<ProductUi, "defaultSchema" | "fileSecurityNotice">): ProductUi {
  const logo = icon.protocol === "file:" ? decodeURIComponent(icon.pathname) : icon.href;
  return Object.freeze({ logo, editor, ...options });
}
