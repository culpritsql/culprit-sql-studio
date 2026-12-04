use culprit_model::Result;

pub(super) struct Line<'a> {
    pub(super) depth: usize,
    pub(super) text: &'a str,
}

pub(super) fn operator_lines(tree: &str) -> impl Iterator<Item = Line<'_>> {
    tree.lines().filter_map(|line| {
        let trimmed = line.trim_start();
        let text = trimmed.strip_prefix("-> ")?;
        Some(Line { depth: (line.len() - trimmed.len()) / 4, text: text.trim_end() })
    })
}

pub(super) fn require_operator_depth(tree: &str) -> Result<()> {
    let mut ancestors = Vec::new();
    let mut first_depth = 0;
    let mut other_depth = 0;
    let mut other_root = false;
    let mut root_is_query = false;
    for line in operator_lines(tree) {
        while ancestors.last().is_some_and(|indent| *indent >= line.depth) {
            ancestors.pop();
        }
        if ancestors.is_empty() {
            if first_depth == 0 {
                root_is_query = split_op(operator_text(line.text).0).0 == "Query";
            } else {
                other_root = true;
            }
        }
        ancestors.push(line.depth);
        if other_root {
            other_depth = other_depth.max(ancestors.len());
        } else {
            first_depth = first_depth.max(ancestors.len());
        }
        let first = first_depth + usize::from(other_root && !root_is_query);
        let other = other_depth + usize::from(other_root);
        if first.max(other) > culprit_model::plan::MAX_PLAN_DEPTH {
            return Err(culprit_model::plan::too_deep());
        }
    }
    Ok(())
}

pub(super) fn operator_text(text: &str) -> (&str, &str) {
    let (head, stats) = match text.find("  (") {
        Some(at) => (&text[..at], &text[at..]),
        None => (text, ""),
    };
    (head, stats)
}

pub(super) fn split_op(head: &str) -> (String, Option<&str>) {
    if let Some(at) = head.find(':') {
        let op = &head[..at];
        if !op.contains(" on ") {
            return (op.trim().to_string(), Some(&head[at..]));
        }
    }
    match head.find(" on ") {
        Some(at) => (head[..at].trim().to_string(), Some(&head[at..])),
        None => (head.trim().to_string(), None),
    }
}
