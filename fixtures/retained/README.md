# Retained inputs

These synthetic, offline inputs exercise Core’s private admission, interpretation,
and redaction rules. The archive web cursor test shares the single retained finding.
Each file contains only the original source and rows, or the individual value
that the test consumes. The tests seal and reopen ranges through the normal
Evidence interfaces when they need a verified original.

The inputs come from the corresponding controlled native captures in Workspace.
They are independent of demo refreshes. When changing a wire contract, review
the affected source, row and proof fields before replacing an input. An input
can deliberately lack rows, scope or a supported native property.

The packages of the engines' adapters need no other engine, so their tests read
captures and questions from here (`mssql_*`, `mysql_*`, `postgres_*`) instead of
building them. The tests `recorded_captures::retained_` of Workspace compare them
with the fixtures.
