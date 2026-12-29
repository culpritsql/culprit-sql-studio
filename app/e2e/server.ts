import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { build, normalizePath, type Rolldown } from "vite";

// Serves the page that the interaction tests open: the demo of `bun run dev`, bundled once. A development server sends
// 300 files with their source maps for every page, and each test starts with an empty browser cache.
//
//     bun e2e/server.ts <port>
process.env.NODE_ENV = "development";
process.env.VITE_DEMO_PACE = "0";
const app = join(import.meta.dir, "..");

/** The modules that a test imports by their path in the source, to reach the store or to install a fixture. */
function importedByTests() {
  const sources = readdirSync(import.meta.dir).map((file) => readFileSync(join(import.meta.dir, file), "utf8"));
  return new Set(sources.flatMap((source) => [...source.matchAll(/"\/((?:src|e2e)\/[^"?]+\.tsx?)[?"]/g)].map((path) => path[1]!)));
}

const inSource = (module: string) => normalizePath(relative(app, module)).replace(/^\.\.\//, "").replace(/\?.*/, "");

/** What the page loads on its own keeps its path in the source, so that a test can hold, refuse or replace it. */
function fileName({ facadeModuleId }: { facadeModuleId?: string | null }) {
  return facadeModuleId && !facadeModuleId.endsWith(".html") ? inSource(facadeModuleId) : "assets/[name]-[hash].js";
}

const { output } = await build({
  root: app,
  mode: "development",
  logLevel: "warn",
  build: {
    write: false,
    minify: false,
    cssMinify: false,
    // A test that refuses a module counts its requests.
    modulePreload: false,
    rolldownOptions: {
      input: ["index.html", ...importedByTests()].map((path) => join(app, path)),
      preserveEntrySignatures: "strict",
      output: {
        entryFileNames: fileName,
        chunkFileNames: fileName,
        // The code that starts with the page is one file. Otherwise each test asks for 80 small ones that tests share.
        codeSplitting: { groups: [{ name: "app", tags: ["$initial"], test: (module) => !/^(?:e2e|src\/test|fixtures)\//.test(inSource(module)) }] },
      },
    },
  },
}) as Rolldown.RolldownOutput;

const files = new Map(output.map((file) => [`/${file.fileName}`, file.type === "chunk"
  ? new Blob([file.code], { type: "text/javascript" })
  : new Blob([file.source as string | Uint8Array<ArrayBuffer>], { type: Bun.file(file.fileName).type })]));

Bun.serve({
  port: Number(process.argv[2]),
  fetch({ url }) {
    const { pathname } = new URL(url);
    const file = files.get(pathname === "/" ? "/index.html" : pathname);
    return file ? new Response(file) : new Response(null, { status: 404 });
  },
});
