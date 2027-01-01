#!/usr/bin/env python3
"""mutate.py <number>: lets a page describe another node than the one of its approval. The tests have to notice it."""
import pathlib, sys
OTHER = "ffffffffffffffffffffffffffffffff"
CASES = [
    # The page says that another node executed it.
    ("crates/engines/yugabyte/knowledge/src/reads/paged.rs",
     "        let node = || before.completed_action_context(after);\n",
     f"""        let node = || {{
            let node = before.completed_action_context(after)?;
            let (member, epoch) = (crate::statements::node_member("{OTHER}"), Some("another start".into()));
            Some(NativeReadContext {{ partition: culprit_protocol::SourcePartition::InstanceLocal {{ member, epoch }}, ..node }})
        }};
"""),
    # The rows of the page belong to another node than the one that executed it.
    ("crates/culprit-provider-roster/src/bindings/yugabyte/captures.rs",
     "            header.partition().clone(),\n",
     f"""            match header.partition() {{
                SourcePartition::InstanceLocal {{ .. }} => SourcePartition::InstanceLocal {{
                    member: culprit_yugabyte_knowledge::statements::node_member("{OTHER}"),
                    epoch: Some("another start".into()),
                }},
                whole => whole.clone(),
            }},
"""),
]
path, old, new = CASES[int(sys.argv[1])]
file = pathlib.Path(path)
text = file.read_text()
assert text.count(old) == 1, path
file.write_text(text.replace(old, new))
