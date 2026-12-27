# Localization

Culprit speaks English, Simplified Chinese, Japanese, Korean, Russian, German, Spanish, French and Portuguese. Every word it shows (the app's buttons and headings, each finding's
title, summary, fix and verify steps, metric labels, notes) comes from a **language catalog**.
The source is the owner fragments and the [locale metadata](../crates/culprit-model/locales/metadata).
[`dev/catalog-owners.toml`](../dev/catalog-owners.toml) assigns each English key to one owner and
lists the fragment directories.

## Adding a language

1. Add `crates/culprit-model/locales/metadata/<code>.json`, using a canonical BCP 47 tag
   (`it`, `pt-BR`, `zh-Hans`, `sr-Latn-RS`). Use the same tag in each owner directory in
   `dev/catalog-owners.toml`. A fragment can start as `{"_meta": {}}`.
2. Fill in the central metadata file:
   - `name`: the language's name for itself (`Italiano`);
   - `english_name`: its name in English (`Italian`);
   - `plural`: the CLDR cardinal rule locale (`it`, `fr`, `pl`, `ar`, `pt-PT`); the shared CLDR data supplies its rules;
   - `direction`: `ltr` or `rtl`;
   - `decimal` and `group`: the decimal and thousands separators (`","` and `"."` in German; `","` and a narrow
     no-break space in French).
3. Use `todo` and `add` below to translate messages. Missing translations read in English.
4. Run `python3 dev/catalog.py bundle --write`, the ownership check below and
   `bun test src/lib/catalogs.test.ts` in `app/`. Run `cargo test --locked -p culprit-model --lib i18n`
   for the native catalog checks.

To translate in batches, or to catch up after English gains messages, `dev/catalog.py` does the bookkeeping:

```sh
python3 dev/catalog.py status                 # how much of English each language says
python3 dev/catalog.py todo it ui.editor. > todo.json   # what Italian lacks (optionally under a prefix), as {key: English}
python3 dev/catalog.py add it todo.json       # import the translated batch into the owner fragments
python3 dev/catalog.py prune it               # drop messages English no longer has, or whose arguments English changed
python3 dev/catalog.py stale it               # translations whose reviewed English changed, even with the same arguments
python3 dev/catalog.py stale --check           # fail if any translation needs source review
python3 dev/catalog.py bundle --write          # refresh the assembled native and UI projections
python3 -B dev/catalog.py ownership --check   # check fragments and projections
python3 dev/catalog.py ownership --write      # after giving a key a new owner in the map, move its messages there
```

A language's terminology (how it says "index", "wait", "scan", "finding"; formal or informal address) is kept in
`locales/glossary/<code>.md`, so every message says a thing the same way. Start one for a new language, and read it
before changing an existing one.

`todo` includes missing and stale messages. Its `_meta.source_hashes` records the English exported for that batch;
leave this metadata intact while translating. `add` refuses a batch if English changed after export. It updates only
the submitted keys' fingerprints in the language catalog. A manually authored batch without metadata records review
against the current English. `review <code>` records a review of the entire catalog; use it only after reviewing every
message. `track <code>` bootstraps older catalogs from Git history without marking old translations as current.

The native build embeds all locales when its locale feature is enabled. The standalone WASM build embeds
its selected English keys. The app includes UI/common messages and keys
referenced by frontend code or generated engine facts. Backend prose arrives already rendered by Rust. Contributor
fingerprints are excluded from runtime assets. Nothing loads a catalog from disk at runtime, and the bundle check
verifies each language's selected messages in the built app.

## The message format

Messages use a subset of [ICU MessageFormat](https://unicode-org.github.io/icu/userguide/format_parse/messages/), which
translation tools know:

| Form | Meaning |
|---|---|
| `{table}` | An argument: a name, or text Culprit has already worded (a duration, a percentage). Numbers are written in the language's digits. |
| `{n, plural, =0 {none} one {# row} other {# rows}}` | A case chosen by the language's plural rule. `#` is the number. |
| `{tense, select, past {took} other {takes}}` | A case chosen by an argument's value; `other` is required. |

Keep every `{argument}` a message has, spelled as in English; reorder them as the language needs. Braces are never
literal text. Write a translation as a whole sentence in your language, not word for word: arguments that are phrases
(`{since}`: "since the server last restarted 3 days ago") are themselves translated messages.

Cardinal cases are `zero`, `one`, `two`, `few`, `many` and `other`; include the categories your language needs and always
include `other`. Exact selectors such as `=0` take precedence. Rules use the absolute numeric value and its decimal
operands. Numeric arguments do not preserve visible trailing zeros (`1.0` is `1`) or compact-number exponents.
Both runtimes use the same pinned CLDR data in `locales/.cldr/`; `python3 dev/update-plurals.py` regenerates it and the
upstream sample vectors in `locales/.tests/plurals.json`. Review the data/version and license when updating it.

## Writing code that shows text

Author English in the owner's `en.json` fragment. Rust renders a message with `t!` (from `culprit_model`), the app with
`t` (from `app/src/lib/i18n.ts`):

```rust
f.title = t!("check.heap_table.title.no_clustered_index", table = &t.name, rows = format::count(rows));
```

```tsx
<h3>{t("ui.dashboard.loading")}</h3>
```

- **Keys** are namespaced: `check.<check_id>.<part>` for a check (`check.heap_table.summary.heap`), `view.<view>.<part>`,
  `insight.<rule>.<part>`, `engine.<part>`, `provider.<engine>.<part>`, `ui.<area>.<part>`, and `common.<part>` for
  words many places share (`common.metric.rows`, `common.noun.time`). Keep a key stable once it exists.
- **One message is one whole sentence** (or one whole label). Never build a sentence from English pieces in code
  ("takes" + "until it stopped"): word order and grammar differ between languages. Where a sentence has variants, write
  each variant as its own message (`...summary.forwarded` and `...summary.forwarded_per_day`), or use `select`. A
  paragraph is sentences joined with a space.
- **Arguments** are names, numbers, SQL, or phrases that are themselves messages. Numbers, sizes, durations and
  percentages are written through `format::` (Rust) or `lib/format.ts` (app), which follow the language.
- **A phrase about a period** ("the last 7 days") is a whole message per unit with the number as a plural, never "the
  last" + a worded span: the words around a number agree with it. Rust provides `culprit_model::last_span_message`, `log_span_message` and
  `since_reset_span_message`; a sentence takes the phrase as its `{window}`. The app chooses with `byPeriod`
  (`app/src/lib/format.ts`). A duration written with an abbreviated unit (`{span}` as "5.2 h") is the one exception:
  translate around it without agreeing with it ("el último periodo de {span}").
- **A number before a noun** is a plural on the number (`{n, plural, one {{count} run} other {{count} runs}}`, with `count`
  the number as written), even where English reads the same for every count: other languages agree with it.
- **A counted noun** is a plural message (`common.noun.time`: `{n, plural, one {time} other {times}}`), handed to helpers
  by key with `key!("common.noun.time")` and said with `support::counted`.
- **Engine vocabulary** (MySQL's "rows examined" against "pages") comes from the engine's facts, not ad-hoc strings.
- **No logic reads text**: decide on facts, then word them. Metrics carry their catalog key through `Metric::said` or
  `Metric::keyed`; de-duplication uses that identity, retaining unkeyed custom metrics. Impact labels that refinement
  updates carry a key through `Impact::set_keyed_label`. Use `Impact::set_label` for custom wording so it clears any
  previous label identity.
- **Render text as text**: the app shows messages as text nodes, never as HTML. A sentence with an element inside (a
  name in bold, a command in `<code>`) is still one message: `tx("ui.drift_panel.compare", {}, { connection: <b>{name}</b> })`
  (`app/src/lib/message-parts.tsx`) puts each element where its `{argument}` is.
- SQL a fix gives is never translated: it is an argument.
- A retained observation uses `message!("key", ...)` and `i18n::Message`, with unformatted `MessageValue` arguments,
  instead of storing the result of `t!` or of a `format::` function. A masked copy hides a plain text unless the
  argument's own word says that it is a name, so give what something is called as `MessageValue::name` or
  `MessageValue::names`. Recorded event titles/details and collector notes render when read. Raw SQL,
  identifiers and user-authored marks remain text. Saved data uses the current format; older formats are not supported.
- Workload source identity stays in `source`; backend text uses `source_name()` and the app uses `workloadSource()`.
  The rendered `source_label` is refreshed for the reader. A scoped provider label retains its arguments in
  `source_message`, so translating a node/role label never changes the counters' identity.
- RTL catalogs set the page's direction. Use logical CSS properties for layout; SQL, identifiers and coordinate plots
  retain LTR isolation. English fallback messages are isolated within an RTL paragraph.

## Checks: decide, then render

Use [Check Kit's `Diagnosis`](../crates/culprit-check-kit/src/check.rs) for typed check wording.

- **`decide(&Scan)`** establishes typed cases from the admitted evidence.
- **`verdict(&Case)`** sets severity, confidence and actionability.
- **`word(&Wording, &Case)`** renders the case in the selected language.

## The language Culprit speaks

The app remembers the chosen language on the device and tells the desktop app, which renders findings in it when it reads
a report (reports are analyzed again on every read, so a saved scan reads in the language chosen now). The CLI takes
`--lang <code>` or `CULPRIT_LANG`. Output for coding agents (the brief, digests, MCP tools, CLI JSON) stays in English.
Select an immutable `culprit_model::i18n::LanguageContext` at the request boundary and pass it to
rendering. The synchronous `scope` helper sets the formatter language for a bounded call.

## Merging catalogs

Resolve changes in the owner fragments and refresh the assembled catalogs with
`python3 dev/catalog.py bundle --write`. The `catalog` merge driver in `.gitattributes` can merge
the tracked projections key by key. Enable it once per clone:

```sh
git config merge.catalog.driver "python3 dev/merge-catalog.py %O %A %B"
```

## Portable Rust builds

Model's `locales` feature embeds the complete catalogs assembled from owner fragments. Native
hosts select it for multilingual output. A standalone consumer can disable default features to
embed English only. Requesting an unavailable language uses English. Plans forwards the Model
locale feature.

The browser package selects Model's `browser-catalog` feature only for its WASM target. There, the build turns each English message in a fragment that the browser reads into a named constant with its key and its text. `browser_owners` in `crates/culprit-model/locales/inputs.json` lists those fragments. The module has no catalog to look a key up in: the linker keeps a message only if a function in the module names its key. Write `t!`, `key!`, `catalog_key!` and `message!` as everywhere else, with ordinary `"key"` string literals. Use `catalog_key!` for tables and selectors that feed a lookup or a recorded message. Use `key!` for string metadata, such as a key sent to the desktop UI. A lookup or a recorded catalog message requires an opaque key. Deserializing text cannot create one. Native callers can continue to use arbitrary strings for lookups and to load saved messages.

A wrapper macro must capture and forward the key as tokens (`$key:tt`) so the generated matcher can see the spelling written at the call. A key without a message in those fragments doesn't compile for the browser: add the message to the fragment of the package that says it. A static table that the module holds keeps the messages of all its keys, also of those that no function reads. After a build, `python3 -B dev/check-boundaries.py --wasm-artifacts` refuses a module that holds a catalog, or the one message that no function asks for.

A key absent from English renders as the raw key in every native build.
