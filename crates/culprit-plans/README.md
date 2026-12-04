# culprit-plans

Plan import, typed admission, portable analysis, comparison, and rendering. The crate depends on
`culprit-model` for the plan wire pair and codec contracts. The caller supplies the installed
registrations and admission context in a `PlanScope`.

Use `detect_in` to identify a format and `read_plan_in` to import it. For saved comparisons and
exports, check both request shapes in Model before decoding either one. Pass the resulting
`PlanWire<F>` values to `compare_in`, `export_plan_in`, or `export_diff_in`. The registered owner
supplies any native advice and view fields after admission.

`deadlocks::parse_in` and `events::parse_in` use the caller's registrations and enforce input bounds.
