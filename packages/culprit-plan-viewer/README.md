# @culpritsql/plan-viewer

Interactive React execution plan diagrams, structural plan diffs, deadlock cycle graphs, and SQL Server Extended Events (`.xel` / XML) viewers extracted from [Culprit SQL Studio](https://github.com/culpritsql/culprit-sql-studio).

- **Standalone repository & docs**: [github.com/culpritsql/culprit-plan-viewer](https://github.com/culpritsql/culprit-plan-viewer)
- **WebAssembly parser companion**: [`@culpritsql/plans`](https://github.com/culpritsql/culprit-plans)

## Scope viewers to their host

Wrap each independent viewer in a `PlanViewerHostProvider`. The adapter supplies the language, number formats and translations. Its `subscribe` method must return an unsubscribe function. Each tree can change language and route clipboard actions independently.

```tsx
import { PlanViewer, PlanViewerHostProvider } from "@culpritsql/plan-viewer";
import "@culpritsql/plan-viewer/styles.css";

<PlanViewerHostProvider i18n={translations} clipboard={copyPlan}>
  <PlanViewer plan={plan} />
</PlanViewerHostProvider>
```

Omit a prop to inherit the parent setting. Pass `null` to use English or the browser clipboard for that tree. A clipboard handler can return `false` to report a failed copy. Components outside a provider use English and the browser clipboard. Inside a component, `usePlanViewer()` returns the active translations and formatting helpers, including `comparisonCost` and `planKindLabel`. Standalone formatting functions always use English.

## Monorepo Commands

Run these commands from the repository root.

```sh
python3 dev/build-plan-viewer.py
python3 dev/check-boundaries.py --plan-viewer-artifacts
node dev/smoke-plan-viewer.mjs
```

Before publishing, run `python3 -B .github/scripts/check_browser_surface.py plan-viewer` with network access. The comparison covers every declaration shipped in `pkg/`, including files moved by an internal refactor. If the surface changed, raise the viewer’s minor or major version in [the package floors](../browser-version-floors.json) and follow [the consumer checks](../culprit-wasm/README.md#changing-either-browser-package). The parser and viewer have independent release versions.

Culprit's desktop UI (`app/`) imports directly from `packages/culprit-plan-viewer/src/*` so desktop and npm stay a single source of truth.

The styles have three sources, which the build joins into `pkg/styles.css`:

| File | Holds | In the app |
|---|---|---|
| `src/theme.css` | The colours, sizes and resets of a viewer without a host | Left out: the app supplies the same tokens |
| `src/controls.css` | Buttons, tags, notices and segmented controls | Imported, and used for the app's own controls |
| `src/styles.css` | Plans, comparisons, deadlocks and event files | Imported |
