import { parse } from "../lib/message-format";

/** What `message` asks for: its arguments, by the way it uses them. Throws on a malformed message. */
export function argumentsOf(message: string): Map<string, "text" | "plural" | "select"> {
  const out = new Map<string, "text" | "plural" | "select">();
  const walk = (nodes: ReturnType<typeof parse>) => {
    for (const n of nodes) {
      if (n.kind === "arg") out.set(n.name, out.get(n.name) ?? "text");
      if (n.kind === "plural" || n.kind === "select") {
        out.set(n.name, n.kind);
        Object.values(n.cases).forEach(walk);
      }
    }
  };
  walk(parse(message));
  return out;
}
