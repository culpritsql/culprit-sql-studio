import { existsSync } from "node:fs";
import { join } from "node:path";
import { type ESTree, parseSync, Visitor } from "vite";
import { root } from "./ui-sources";

/** A type with the names both languages share. A type only one side can name is `any`, which agrees with everything. */
type Shape = { name: string; of: Shape[] };
type Command = { command: string; args: string[]; result: Shape };
/** A command with the API method that sends it, unless a request sends it for every method it serves. */
type Call = Command & { method?: string };

const any: Shape = { name: "any", of: [] };
const leaf = (name: string): Shape => ({ name, of: [] });
/** A name both sides can know, because Rust generated its TypeScript type. */
const named = (name: string): Shape => existsSync(join(root, "app/src/gen", `${name}.ts`)) ? leaf(name) : any;

const show = ({ name, of }: Shape): string => of.length ? `${name}<${of.map(show).join(", ")}>` : name;

function agree(a: Shape, b: Shape): boolean {
  if (a === any || b === any) return true;
  return a.name === b.name && a.of.length === b.of.length && a.of.every((part, i) => agree(part, b.of[i]!));
}

/** The pieces of a Rust list between commas that sit outside brackets. */
function listed(text: string): string[] {
  const parts = [""];
  let depth = 0;
  for (const char of text.replaceAll("->", "")) {
    if ("<([{".includes(char)) depth += 1;
    if (">)]}".includes(char)) depth -= 1;
    if (char === "," && depth === 0) parts.push("");
    else parts[parts.length - 1] += char;
  }
  return parts.map((part) => part.trim()).filter(Boolean);
}

const RUST_WORDS: Record<string, string> = { String: "string", bool: "boolean", u32: "number", u64: "number", usize: "number", f64: "number" };

function rustShape(type: string): Shape {
  if (type.startsWith("(")) {
    const parts = listed(type.slice(1, -1));
    return parts.length ? { name: "tuple", of: parts.map(rustShape) } : leaf("void");
  }
  const [, path = "", inner = ""] = type.match(/^([\w:]+)(?:<([\s\S]*)>)?$/) ?? [];
  const name = path.split("::").at(-1)!;
  if (/^(?:Desktop)?Result$/.test(name)) return rustShape(inner);
  if (name === "Option") return { name: "nullable", of: [rustShape(inner)] };
  if (name === "Vec") return { name: "list", of: [rustShape(inner)] };
  return RUST_WORDS[name] ? leaf(RUST_WORDS[name]) : named(name);
}

/** What Tauri or the app hands a command itself; the caller doesn't send these. */
const SUPPLIED = /^(?:[\w:]*::)?(?:Ws|AppLang|LocalizedWorkspace|State|AppHandle|Window|Webview|WebviewWindow)(?:<[\s\S]*>)?$/;

/** Every command in `generate_handler!`, with the arguments a caller sends and what it returns. */
export function registeredCommands(app: string, module: (path: string) => string): Command[] {
  const list = app.split("generate_handler![")[1]!.split("]")[0]!;
  return listed(list).map((path) => {
    const at = path.lastIndexOf("::");
    const command = path.slice(at + 2);
    const declared = module(path.slice(0, at).replaceAll("::", "/")).match(
      new RegExp(`#\\[tauri::command(?:\\(async\\))?\\][^#{}]*?\\bfn ${command}\\(([\\s\\S]*?)\\)\\s*(?:->\\s*([^{]*?))?\\s*\\{`));
    if (!declared) throw new Error(`${command} is registered, and its declaration wasn't found`);
    const args = listed(declared[1]!).flatMap((parameter) => {
      const [name, type] = parameter.split(/:([\s\S]*)/) as [string, string];
      return SUPPLIED.test(type.trim()) ? [] : [name.trim().replace(/_(\w)/g, (_, letter: string) => letter.toUpperCase())];
    });
    return { command, args, result: rustShape(declared[2]?.trim() || "()") };
  });
}

/** The name a type was generated under, whatever this file calls it. */
type Names = Map<string, string>;

function typeShape(type: ESTree.TSType, names: Names): Shape {
  switch (type.type) {
    case "TSStringKeyword": return leaf("string");
    case "TSBooleanKeyword": return leaf("boolean");
    case "TSNumberKeyword": return leaf("number");
    case "TSVoidKeyword": return leaf("void");
    case "TSArrayType": return { name: "list", of: [typeShape(type.elementType, names)] };
    case "TSTupleType": return { name: "tuple", of: type.elementTypes.map((part) => typeShape(part as ESTree.TSType, names)) };
    case "TSUnionType": {
      const known = type.types.filter((part) => part.type !== "TSNullKeyword");
      return type.types.length === 2 && known.length === 1 ? { name: "nullable", of: [typeShape(known[0]!, names)] } : any;
    }
    case "TSTypeReference":
      return type.typeName.type === "Identifier" ? named(names.get(type.typeName.name) ?? type.typeName.name) : any;
    default: return any;
  }
}

/** Each interface method with what its promise resolves to. */
export function promisedResults(source: string): Map<string, Shape> {
  const { program } = parseSync("api.ts", source);
  const names: Names = new Map();
  const promised = new Map<string, Shape>();
  new Visitor({
    ImportSpecifier: ({ imported, local }) => { if (imported.type === "Identifier") names.set(local.name, imported.name); },
    TSTypeAliasDeclaration({ id, typeAnnotation: type }) {
      if (type.type === "TSTypeReference" && type.typeName.type === "Identifier") names.set(id.name, names.get(type.typeName.name) ?? type.typeName.name);
    },
    TSMethodSignature({ key, returnType }) {
      const promise = returnType?.typeAnnotation;
      const result = promise?.type === "TSTypeReference" ? promise.typeArguments?.params[0] : undefined;
      if (key.type === "Identifier" && result) promised.set(key.name, typeShape(result, names));
    },
  }).visit(program);
  return promised;
}

/** Every command a module sends through `invoke`, or through the requests `ownedRequests` begins and cancels. */
export function sentCommands(source: string, promised: Map<string, Shape>): Call[] {
  const { program } = parseSync("api.ts", source);
  const sent: Call[] = [];
  const texts = new Map<string, string>();
  const owned = new Set<string>();
  let method = "";
  const text = (value?: ESTree.Node): string => {
    if (value?.type === "Literal" && typeof value.value === "string") return value.value;
    const constant = value?.type === "Identifier" ? texts.get(value.name) : undefined;
    if (constant === undefined) throw new Error("A command has to be sent by a name that can be read here");
    return constant;
  };
  new Visitor({
    VariableDeclarator({ id, init }) {
      if (id.type !== "Identifier" || !init) return;
      const value = init.type === "TSSatisfiesExpression" ? init.expression : init;
      if (value.type === "Literal") texts.set(id.name, String(value.value));
      if (value.type !== "CallExpression" || value.callee.type !== "Identifier" || value.callee.name !== "ownedRequests") return;
      owned.add(id.name);
      for (const command of value.arguments.slice(1)) sent.push({ command: text(command), args: ["requestId"], result: leaf("void") });
    },
    Property({ key, value }) {
      if (key.type === "Identifier" && value.type === "ArrowFunctionExpression") method = key.name;
    },
    CallExpression({ callee, arguments: [command, args], typeArguments }) {
      if (callee.type !== "Identifier" || (callee.name !== "invoke" && !owned.has(callee.name))) return;
      const names = args?.type === "ObjectExpression" ? args.properties.map((property) => {
        if (property.type !== "Property" || property.key.type !== "Identifier") throw new Error(`${text(command)} has to name its arguments`);
        return property.key.name;
      }) : [];
      const explicit = typeArguments?.params[0];
      sent.push({
        method,
        command: text(command),
        args: owned.has(callee.name) ? [...names, "requestId"] : names,
        result: explicit ? typeShape(explicit, new Map()) : promised.get(method) ?? any,
      });
    },
  }).visit(program);
  return sent;
}

/** Where the two sides disagree, one line each. */
export function disagreements(registered: Command[], sent: Call[]): string[] {
  const known = new Map(registered.map((command) => [command.command, command]));
  const called = new Set(sent.map(({ command }) => command));
  return [
    ...registered.filter(({ command }) => !called.has(command)).map(({ command }) => `${command} is registered, and nothing calls it`),
    ...sent.flatMap(({ command, args, result }) => {
      const target = known.get(command);
      if (!target) return [`${command} is called, and no such command is registered`];
      return [
        ...target.args.filter((name) => !args.includes(name)).map((name) => `${command} takes ${name}, and the call leaves it out`),
        ...args.filter((name) => !target.args.includes(name)).map((name) => `${command} is sent ${name}, which it doesn't take`),
        ...agree(target.result, result) ? [] : [`${command} returns ${show(target.result)}, and the call reads ${show(result)}`],
      ];
    }),
  ];
}
