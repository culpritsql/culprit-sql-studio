// What the SQL editor adds to CodeMirror: lint marks, colors from the app's code tokens, and the dialect's language
// with completion from the connection's catalog.
import { completeFromList, type CompletionContext, type CompletionSource } from "@codemirror/autocomplete";
import * as languages from "@codemirror/lang-sql";
import { HighlightStyle, LanguageSupport, syntaxHighlighting } from "@codemirror/language";
import { EditorState, StateEffect, StateField, type Extension } from "@codemirror/state";
import { Decoration, EditorView, type DecorationSet } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import type { Catalog } from "../../gen/Catalog";
import type { Engine } from "../../gen/Engine";
import type { Finding } from "../../gen/Finding";
import type { Report } from "../../gen/Report";
import { completionConfig } from "../../lib/completion";
import { locateFindingSpan } from "../../lib/editor-sql";
import { productUi } from "../../lib/product-ui";

/** Replace the lint marks with these findings' spans. */
export const setLintEffect = StateEffect.define<{ source: string; findings: Finding[] }>();

/** The live linter's marks: each finding underlines the statement it is about. */
export const lintField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(decorations, tr) {
    decorations = decorations.map(tr.changes);
    for (const effect of tr.effects) {
      if (effect.is(setLintEffect)) {
        const docText = tr.state.doc.toString();
        const { source, findings } = effect.value;
        const marks = findings
          .map((f) => {
            const span = locateFindingSpan(docText, f, source);
            if (!span) return null;
            const cls = f.severity === "high" ? "cm-lint-error" : "cm-lint-warn";
            return Decoration.mark({ class: cls, attributes: { title: f.title } }).range(span[0], span[1]);
          })
          .filter((r): r is NonNullable<typeof r> => r !== null)
          .sort((a, b) => a.from - b.from);
        decorations = Decoration.set(marks, true);
      }
    }
    return decorations;
  },
  provide: (field) => EditorView.decorations.from(field),
});

/** SQL colors from the same tokens as every other code block, so they follow light and dark mode. */
export const sqlColors = syntaxHighlighting(
  HighlightStyle.define([
    { tag: [tags.keyword, tags.operatorKeyword, tags.modifier], color: "var(--code-keyword)" },
    { tag: [tags.string, tags.special(tags.string)], color: "var(--code-string)" },
    { tag: [tags.number, tags.bool, tags.null], color: "var(--code-number)" },
    { tag: [tags.comment, tags.lineComment, tags.blockComment], color: "var(--code-comment)", fontStyle: "italic" },
    { tag: [tags.special(tags.name), tags.variableName], color: "var(--code-param)" },
    { tag: [tags.typeName, tags.standard(tags.name)], color: "var(--code-keyword)" },
  ]),
);

function inMemberName(context: CompletionContext): boolean {
  return /[\w"`\]]\.\w*$/.test(context.state.sliceDoc(Math.max(0, context.pos - 120), context.pos));
}

/** The engine's SQL language and completions, or plain editing with bare catalog names. */
export function sqlLanguage(engine: Engine, product: string | null | undefined, catalog: Catalog | null, report: Report | null): Extension {
  const presentation = productUi(engine, product);
  const dialect = presentation?.editor(languages);
  if (!dialect) {
    // Without a language we cannot resolve aliases or quote names. Offer only observed bare table names.
    const names = new Set(catalog?.tables.map((table) => table.name).filter((name) => /^[a-z_]\w*$/i.test(name)));
    if (!names.size) return [];
    const tables = completeFromList([...names].map((label) => ({ label, type: "class" })));
    return EditorState.languageData.of(() => [{ autocomplete: (context: CompletionContext) => inMemberName(context) ? null : tables(context) }]);
  }
  const keywords = languages.keywordCompletionSource(dialect, true);
  const keywordsOutsideMembers: CompletionSource = (context) => inMemberName(context) ? null : keywords(context);
  return new LanguageSupport(dialect.language, [
    dialect.language.data.of({ autocomplete: languages.schemaCompletionSource({ dialect, ...completionConfig(catalog, report, presentation?.defaultSchema) }) }),
    dialect.language.data.of({ autocomplete: keywordsOutsideMembers }),
  ]);
}
