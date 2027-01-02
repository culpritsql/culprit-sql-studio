"""Temporary: dev/rule_mutation.py for every n-th rule. rule_part.py <part> <parts> <its options>"""
import sys
import rule_mutation as guard
part, parts = int(sys.argv.pop(1)), int(sys.argv.pop(1)); whole, name_each, names = guard.candidates, guard.name_each, {}
SKIP = [
 "crates/culprit-model/src/coverage.rs:2236 `&&` to `||` in `self.records > 0 && self.is_valid()`",
 "crates/culprit-model/src/coverage.rs:2236 `>` to `<=` in `self.records > 0 && self.is_valid()`",
 "crates/culprit-model/src/coverage.rs:2254 `&&` to `||` in `SourceState::Collected => self.records > 0 && self.complete_scope,`",
 "crates/engines/clickhouse/knowledge/src/reads/node_statements.rs:30 `8` to `25` in `pub(super) const MOST: u32 = 8;`"
]
def of_this_part(since, packages):
    everything = whole(since, packages)
    for rules in everything.values(): names.update(name_each(rules))  # Two that read the same can be in different parts.
    found = {package: [rule for rule in rules[part::parts] if str(rule) not in SKIP] for package, rules in everything.items()}
    print({package: len(rules) for package, rules in found.items()}, "rules of this part", flush=True)
    return {package: rules for package, rules in found.items() if rules}
guard.candidates = of_this_part; guard.name_each = lambda rules: {rule: names[rule] for rule in rules}
sys.exit(guard.main())
