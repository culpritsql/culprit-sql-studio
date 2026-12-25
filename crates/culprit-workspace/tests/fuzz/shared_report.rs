//! What a shared report hides, each with its reason.

use super::disclosure_both_sides::Differences;

pub static LISTED: Differences = Differences {
    withheld: &[
        ("evidence", "the raw scan that the report was made from"),
        ("snapshot.observations[].key", "an observation that doesn't confirm its key can hold any text there"),
        (
            "snapshot.observations[].identity*",
            "an observation that doesn't confirm its identity can hold any text there",
        ),
        ("snapshot.deadlocks.deadlocks[].resources[].id", "a lock's native ID can hold the key of a row"),
        ("snapshot.workload.queries[].plan.raw", "the engine's own plan document"),
        ("snapshot.workload.queries[].plan.view*", "the reader derives it again from the shared plan"),
        ("snapshot.workload.queries[].plan.insights*", "the reader derives it again from the shared plan"),
    ],
    added: &[
        ("snapshot.indexes[].filter_facts", "read from the filter before its values are hidden"),
        ("snapshot.workload.queries[].plan.facts.statement_hints", "read from the statement before its text is masked"),
        ("snapshot.workload.queries[].plan.facts.constants_redacted", "says that the values of the plan are hidden"),
        (
            "snapshot.observations[].body.data.fact.data.read.origin.positions[].payload_sha256",
            "covers the row of the copy",
        ),
        ("snapshot.observations[].body.data.fact.data.read.origin.shared_copy", "says that the copy hides a digest"),
    ],
    masked: &[
        ("snapshot.observations[].body.data.fact.data.observation.partition_id", "made from the partition's values"),
        (
            "snapshot.observations[].body.data.fact.data.read.observations[].body.data.fact.data.filter.native_sha256",
            "a digest of SQL with literals, which a guess could confirm",
        ),
        ("snapshot.workload.queries[].text", "SQL with literals"),
        ("snapshot.workload.queries[].plan.statement", "SQL with literals"),
        ("snapshot.workload.queries[].plans[].compiled", "parameter values"),
        ("findings[].metrics[].text", "an engine's error, which can quote a value"),
        ("snapshot.workload.queries[].plan.props.*", "expressions with literals"),
        ("snapshot.workload.queries[].plan.facts.compiled_parameters", "parameter values"),
        ("snapshot.workload.queries[].plan.facts.conversions[].expression", "an expression with literals"),
        ("snapshot.workload.queries[].plan.root.predicate", "an expression with literals"),
        ("snapshot.workload.queries[].plan.root.seek_predicate", "an expression with literals"),
        ("snapshot.workload.queries[].plan.root.detail", "an expression with literals"),
        ("snapshot.workload.queries[].plan.root.props.*", "expressions with literals"),
        ("snapshot.workload.queries[].plan.root.facts.conditions[]", "expressions with literals"),
    ],
    arguments: &[("expression", "a condition of the plan, which can hold a literal")],
    // It has a recipe under `facts.messages`, where its arguments are compared one by one.
    sentences: &[("findings[].summary", "a sentence can quote a condition of the plan")],
};
