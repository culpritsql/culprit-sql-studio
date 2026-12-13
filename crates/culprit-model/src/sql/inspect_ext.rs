//! Statement shape and object inspection: table/alias references, CTE write targets, pagination, and DDL/hint checks.

use super::inspect::identifier_without_escapes;
use super::lexer::{Token, readings_for_grammar};
use super::without_parameter_list;
use crate::dialect::{CompilationDirective, GrammarProfile};
use crate::{PlanRelationName, SqlIdent};

/// A read may return results to its caller or route all of them elsewhere.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadDestination {
    Client,
    Redirected,
}

/// Trust only a single read with an unambiguous destination in every lexical mode.
pub fn read_destination_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<ReadDestination> {
    let statement = super::main_statement(text);
    let mut agreed = None;
    for &mode in grammar.modes {
        let tokens = super::lexer::lex_for_grammar(statement, grammar, mode).ok()?;
        let destination = read_destination(&tokens)?;
        if agreed.is_some_and(|earlier| earlier != destination) {
            return None;
        }
        agreed = Some(destination);
    }
    agreed
}

fn read_destination(tokens: &[Token<'_>]) -> Option<ReadDestination> {
    let tokens = match tokens {
        [one @ .., Token::Semicolon(_)] => one,
        _ => tokens,
    };
    let [Token::Word(verb), body @ ..] = tokens else { return None };
    if !["select", "values", "table"].iter().any(|keyword| verb.eq_ignore_ascii_case(keyword)) {
        return None;
    }
    let mut depth = 0usize;
    let mut redirected = verb.eq_ignore_ascii_case("select") && assigns_variable(body);
    for token in body {
        match token {
            Token::Semicolon(_) => return None,
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth = depth.checked_sub(1)?,
            Token::Word(word) if depth == 0 && word.eq_ignore_ascii_case("into") => redirected = true,
            _ => {}
        }
    }
    (depth == 0).then_some(if redirected { ReadDestination::Redirected } else { ReadDestination::Client })
}

/// Inspect the first projection after any SELECT modifiers. A variable in an
/// expression or predicate is an input and does not redirect the result.
fn assigns_variable(mut tokens: &[Token<'_>]) -> bool {
    while let [Token::Word(word), rest @ ..] = tokens {
        if word.eq_ignore_ascii_case("top") {
            tokens = after_limit(rest);
        } else if ["all", "distinct", "percent", "with", "ties"]
            .iter()
            .any(|keyword| word.eq_ignore_ascii_case(keyword))
        {
            tokens = rest;
        } else {
            break;
        }
    }
    let operator = match tokens {
        [Token::Word(name), rest @ ..] if name.starts_with('@') && !name.starts_with("@@") => rest,
        [Token::Punct('@'), Token::Word(_), rest @ ..] => rest,
        _ => return false,
    };
    matches!(operator, [Token::Punct('='), ..] | [Token::Punct(':'), Token::Punct('='), ..])
}

fn after_limit<'a, 's>(tokens: &'a [Token<'s>]) -> &'a [Token<'s>] {
    if matches!(tokens.first(), Some(Token::Punct('('))) {
        let mut depth = 0;
        for (index, token) in tokens.iter().enumerate() {
            match token {
                Token::Punct('(') => depth += 1,
                Token::Punct(')') => {
                    depth -= 1;
                    if depth == 0 {
                        return &tokens[index + 1..];
                    }
                }
                _ => {}
            }
        }
        return &[];
    }
    let digits = tokens.iter().take_while(|token| matches!(token, Token::Punct('0'..='9'))).count();
    &tokens[digits..]
}

pub fn isolated_counter_update_for_grammar(text: &str, grammar: &GrammarProfile, column: &str) -> bool {
    let is_counter =
        |token| identifier_without_escapes(token, grammar).is_some_and(|name| name.eq_ignore_ascii_case(column));
    let Ok(readings) = readings_for_grammar(without_parameter_list(text), grammar) else { return false };
    readings.iter().all(|tokens| {
        if !matches!(tokens.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("update")) {
            return false;
        }
        let Some(set) = tokens.iter().position(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("set"))) else {
            return false;
        };
        let Some(eq) = tokens[set + 1..].iter().position(|t| *t == Token::Punct('=')) else { return false };
        let lhs = &tokens[set + 1..set + 1 + eq];
        if !lhs.last().is_some_and(is_counter) {
            return false;
        }
        let mut depth = 0;
        let mut end = tokens.len();
        for (i, t) in tokens.iter().enumerate().skip(set + 1) {
            match t {
                Token::Punct('(') => depth += 1,
                Token::Punct(')') => depth = (depth - 1).max(0),
                Token::Punct(',') if depth == 0 => return false,
                Token::Word(w)
                    if depth == 0
                        && ["output", "returning", "where", "from"].iter().any(|k| w.eq_ignore_ascii_case(k)) =>
                {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        let Some(at) = tokens.iter().position(
            |t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("output") || w.eq_ignore_ascii_case("returning")),
        ) else {
            return grammar.counter_update_last_insert_id
                && tokens[set + 1..end]
                    .iter()
                    .any(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("last_insert_id")));
        };
        let tail = &tokens[at + 1..];
        let stop = tail
            .iter()
            .position(|t| {
                matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("where") || w.eq_ignore_ascii_case("from"))
                    || matches!(t, Token::Semicolon(_))
            })
            .unwrap_or(tail.len());
        let names: Vec<_> = tail[..stop].iter().filter(|t| !matches!(t, Token::Punct('.'))).collect();
        match names.as_slice() {
            [c] => is_counter(c),
            [table, c] => {
                identifier_without_escapes(table, grammar).is_some_and(|name| !name.eq_ignore_ascii_case("deleted"))
                    && is_counter(c)
            }
            _ => false,
        }
    })
}

pub fn cte_write_target_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<String> {
    fn name(tokens: &[Token<'_>], at: &mut usize, grammar: &GrammarProfile) -> Option<String> {
        let mut parts = Vec::new();
        loop {
            let part = identifier_without_escapes(tokens.get(*at)?, grammar)?;
            // The display target is a dotted string, so a dot inside a quoted part cannot be represented without
            // ambiguity. Keep that uncommon shape unresolved instead of naming the wrong base table.
            if part.starts_with('@') || part.contains(['.', ']', '"', '`']) {
                return None;
            }
            parts.push(part.to_string());
            *at += 1;
            if tokens.get(*at) != Some(&Token::Punct('.')) {
                break;
            }
            *at += 1;
        }
        Some(parts.join("."))
    }
    fn read(tokens: &[Token<'_>], grammar: &GrammarProfile) -> Option<String> {
        let tokens = &tokens[tokens.iter().take_while(|t| matches!(t, Token::Semicolon(_))).count()..];
        let word = |i: usize, k: &str| matches!(tokens.get(i), Some(Token::Word(w)) if w.eq_ignore_ascii_case(k));
        if !word(0, "with") {
            return None;
        }
        let mut at = if word(1, "recursive") { 2 } else { 1 };
        let mut ctes: Vec<(String, Option<String>)> = Vec::new();
        loop {
            let cte = name(tokens, &mut at, grammar)?;
            if !word(at, "as") {
                return None;
            }
            at += 1;
            if word(at, "not") {
                at += 1;
            }
            if word(at, "materialized") {
                at += 1;
            }
            if tokens.get(at) != Some(&Token::Punct('(')) {
                return None;
            }
            at += 1;
            let start = at;
            let mut depth = 1;
            while let Some(t) = tokens.get(at) {
                match t {
                    Token::Punct('(') => depth += 1,
                    Token::Punct(')') => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
                at += 1;
            }
            if depth != 0 {
                return None;
            }
            let body = &tokens[start..at];
            let sources: Vec<_> = body
                .iter()
                .enumerate()
                .filter(|(_, t)| {
                    matches!(
                        t,
                        Token::Word(w)
                            if ["from", "join", "union", "intersect", "except"]
                                .iter()
                                .any(|k| w.eq_ignore_ascii_case(k))
                    )
                })
                .collect();
            let base = if let [(i, Token::Word(w))] = sources.as_slice() {
                if w.eq_ignore_ascii_case("from") {
                    let mut from = i + 1;
                    let n = name(body, &mut from, grammar)?;
                    let mut depth = 0;
                    let ambiguous = body[from..]
                        .iter()
                        .take_while(|t| {
                            !matches!(
                                t,
                                Token::Word(w)
                                    if ["where", "order", "group", "limit", "offset"]
                                        .iter()
                                        .any(|k| w.eq_ignore_ascii_case(k))
                            )
                        })
                        .any(|t| {
                            match t {
                                Token::Punct('(') => depth += 1,
                                Token::Punct(')') => depth = (depth - 1).max(0),
                                Token::Punct(',') if depth == 0 => return true,
                                _ => {}
                            }
                            false
                        });
                    if matches!(body.get(from), Some(Token::Punct(',' | '('))) || ambiguous {
                        None
                    } else if let Some((_, base)) = ctes.iter().find(|(c, _)| c.eq_ignore_ascii_case(&n)) {
                        base.clone()
                    } else if n.eq_ignore_ascii_case(&cte) {
                        None
                    } else {
                        Some(n)
                    }
                } else {
                    None
                }
            } else {
                None
            };
            ctes.push((cte, base));
            at += 1;
            if tokens.get(at) != Some(&Token::Punct(',')) {
                break;
            }
            at += 1;
        }
        if !word(at, "update") && !word(at, "delete") {
            return None;
        }
        at += 1;
        if word(at, "from") {
            at += 1;
        }
        let target = name(tokens, &mut at, grammar)?;
        ctes.into_iter().find(|(c, _)| c.eq_ignore_ascii_case(&target))?.1
    }
    let readings = readings_for_grammar(without_parameter_list(text), grammar).ok()?;
    let first = read(readings.first()?, grammar)?;
    readings.iter().all(|t| read(t, grammar).as_deref() == Some(first.as_str())).then_some(first)
}

/// Keep each qualifier separate and require all lexical modes to resolve the
/// same written relation. A joined relation alone cannot authorize write advice.
pub fn write_relation_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<PlanRelationName> {
    let body = super::statement_body(text);
    let main = super::main_statement(body);
    if body.len() != main.len() {
        if let Some(base) = cte_write_target_for_grammar(body, grammar) {
            // The CTE reader admits only names whose parts contain no embedded dots.
            return relation_from_parts(&base.split('.').map(SqlIdent::new).collect::<crate::Result<Vec<_>>>().ok()?);
        }
        let target = read_write_relation(main, grammar)?;
        if target.schema.is_none()
            && readings_for_grammar(body, grammar)
                .ok()?
                .iter()
                .any(|tokens| super::inspect::shadows_table(tokens, target.relation.as_str(), grammar))
        {
            return None;
        }
        return Some(target);
    }
    read_write_relation(main, grammar)
}

fn read_write_relation(text: &str, grammar: &GrammarProfile) -> Option<PlanRelationName> {
    let mut agreed = None;
    for &mode in grammar.modes {
        let tokens = super::lexer::lex_for_grammar(text, grammar, mode).ok()?;
        let target = write_relation(&tokens, grammar)?;
        if agreed.as_ref().is_some_and(|earlier| earlier != &target) {
            return None;
        }
        agreed = Some(target);
    }
    agreed
}

fn write_relation(tokens: &[Token<'_>], grammar: &GrammarProfile) -> Option<PlanRelationName> {
    use crate::dialect::maintenance::name_end;
    let tokens = match tokens {
        [one @ .., Token::Semicolon(_)] => one,
        _ => tokens,
    };
    let [Token::Word(verb), body @ ..] = tokens else { return None };
    let mut rest = body;
    if !["insert", "update", "delete", "merge"].iter().any(|keyword| verb.eq_ignore_ascii_case(keyword))
        || rest.iter().any(|token| matches!(token, Token::Semicolon(_)))
    {
        return None;
    }
    while let [Token::Word(word), after @ ..] = rest {
        if word.eq_ignore_ascii_case("top") {
            rest = after_limit(after);
            if rest.len() == after.len() {
                return None;
            }
            if crate::dialect::maintenance::word(rest, 0, "percent") {
                rest = &rest[1..];
            }
        } else if ["into", "from", "only", "low_priority", "quick", "ignore", "delayed", "high_priority"]
            .iter()
            .any(|keyword| word.eq_ignore_ascii_case(keyword))
        {
            rest = after;
        } else {
            break;
        }
    }
    let end = name_end(rest, 0)?;
    if matches!(rest.get(end), Some(Token::Punct(','))) {
        return None;
    }
    let direct = relation_from_tokens(&rest[..end], grammar)?;
    if direct.schema.is_some() || verb.eq_ignore_ascii_case("insert") || verb.eq_ignore_ascii_case("merge") {
        return Some(direct);
    }
    // A write can name an alias whose full relation appears later in FROM.
    // The display alias map deliberately omits database qualifiers.
    let mut matches = Vec::new();
    super::inspect::visit_table_refs(&rest[end..], grammar, |name, alias| {
        let Some(alias) = alias else { return };
        let target = direct.relation.as_str();
        if alias == target || (grammar.catalog_identifier_case_may_be_ambiguous && alias.eq_ignore_ascii_case(target)) {
            matches.push(relation_from_tokens(name, grammar));
        }
    });
    match matches.len() {
        0 => Some(direct),
        1 => matches.pop()?,
        _ => None,
    }
}

fn relation_from_tokens(tokens: &[Token<'_>], grammar: &GrammarProfile) -> Option<PlanRelationName> {
    let decode = |token: &Token<'_>| {
        let part = identifier_without_escapes(token, grammar)?;
        if matches!(token, Token::Word(_)) && !super::inspect::bare_relation_name(part) {
            return None;
        }
        if grammar.lowercase_bare_catalog_identifiers && matches!(token, Token::Word(_)) {
            SqlIdent::new(part.to_ascii_lowercase()).ok()
        } else {
            SqlIdent::new(part).ok()
        }
    };
    relation_from_parts(&tokens.iter().step_by(2).map(decode).collect::<Option<Vec<_>>>()?)
}

fn relation_from_parts(parts: &[SqlIdent]) -> Option<PlanRelationName> {
    let (relation, prefix) = parts.split_last()?;
    let (catalog, schema) = match prefix {
        [] => (None, None),
        [schema] => (None, Some(schema.clone())),
        [catalog, schema] => (Some(catalog.clone()), Some(schema.clone())),
        _ => return None,
    };
    Some(PlanRelationName { catalog, schema, relation: relation.clone() })
}

pub fn resolve_write_targets_for_grammar<P, C, V, W>(
    queries: &mut [crate::workload::QueryStat<P, C, V, W>],
    grammar: &GrammarProfile,
) {
    for q in queries {
        q.resolved_write_target = cte_write_target_for_grammar(&q.text, grammar);
    }
}

/// Extract an application call-site annotation from SQL comments (Marginalia, SqlCommenter, Rails Query Logs, or
/// `path/to/file.ext:line` comments). Returns `None` when the statement carries no call-site comment.
pub fn extract_call_site(sql: &str) -> Option<String> {
    let mut comments = Vec::new();
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        if i < bytes.len() && bytes[i] == q {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            b'$' => {
                // Skip PostgreSQL dollar-quoted strings ($tag$...$tag$ or $$...$$)
                let tag_start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'$' {
                    i += 1;
                    let tag = &bytes[tag_start..i];
                    while i + tag.len() <= bytes.len() {
                        if &bytes[i..i + tag.len()] == tag {
                            i += tag.len();
                            break;
                        }
                        i += 1;
                    }
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let start = i + 2;
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                if let Some(body) = sql.get(start..i) {
                    comments.push(body.trim());
                }
                i = (i + 2).min(bytes.len());
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let start = i + 2;
                i += 2;
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
                if let Some(body) = sql.get(start..i) {
                    comments.push(body.trim());
                }
            }
            _ => i += 1,
        }
    }
    for comment in comments {
        if let Some(site) = parse_comment_call_site(comment) {
            return Some(site);
        }
    }
    None
}

fn parse_comment_call_site(comment: &str) -> Option<String> {
    let mut file = None;
    let mut line = None;
    let mut func = None;
    let mut controller = None;
    let mut action = None;
    let mut route = None;
    let mut job = None;

    for part in split_comment_kv(comment) {
        let Some((raw_k, raw_v)) = part.split_once('=').or_else(|| {
            let (k, v) = part.split_once(':')?;
            // Avoid treating bare `path/to/file.rb:42` as key=`path/to/file.rb`, val=`42`
            (!has_source_extension(k.trim())).then_some((k, v))
        }) else {
            continue;
        };
        let k = raw_k.trim().trim_start_matches(['*', '@']).to_ascii_lowercase();
        let v = unquote_comment_val(raw_v.trim());
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "file" | "filepath" | "source" => file = Some(v),
            "line" | "lineno" => line = Some(v),
            "function" | "func" | "method" => func = Some(v),
            "controller" => controller = Some(v),
            "action" => action = Some(v),
            "route" => route = Some(v),
            "job" => job = Some(v),
            _ => {}
        }
    }

    let mut location = match (file, line) {
        (Some(f), Some(l)) if split_file_and_line(&f).1.is_none() && l.chars().all(|c| c.is_ascii_digit()) => {
            Some(format!("{f}:{l}"))
        }
        (Some(f), _) if is_file_line_token(&f) => Some(f),
        (_, Some(l)) if is_file_line_token(&l) => Some(l),
        (Some(f), _) if has_source_extension(&f) => Some(f),
        _ => None,
    };

    if location.is_none() {
        for word in comment.split_whitespace() {
            let trimmed = word.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '\'' | '"' | '`'));
            if is_file_line_token(trimmed) {
                location = Some(trimmed.to_string());
                break;
            }
        }
    }

    let mut context = Vec::new();
    if let Some(f) = func {
        context.push(format!("function={f}"));
    }
    if let Some(r) = route {
        context.push(format!("route={r}"));
    }
    if let Some(c) = controller {
        context.push(format!("controller={c}"));
    }
    if let Some(a) = action {
        context.push(format!("action={a}"));
    }
    if let Some(j) = job {
        context.push(format!("job={j}"));
    }

    match (location, context.is_empty()) {
        (Some(loc), true) => Some(loc),
        (Some(loc), false) => Some(format!("{loc} ({})", context.join(", "))),
        (None, false) => Some(context.join(", ")),
        (None, true) => None,
    }
}

fn split_comment_kv(comment: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    let bytes = comment.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        if in_quote.is_some() && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        match (in_quote, bytes[i]) {
            (Some(q), b) if b == q => in_quote = None,
            (None, b'\'' | b'"') => in_quote = Some(bytes[i]),
            (None, b',' | b'\n' | b'\r' | b';') => {
                if let Some(slice) = comment.get(start..i) {
                    let trimmed = slice.trim();
                    if !trimmed.is_empty() {
                        chunks.push(trimmed);
                    }
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(slice) = comment.get(start..) {
        let trimmed = slice.trim();
        if !trimmed.is_empty() {
            chunks.push(trimmed);
        }
    }
    let mut out = Vec::new();
    for chunk in chunks {
        if chunk.split_whitespace().filter(|w| w.contains('=')).count() > 1 {
            out.extend(split_whitespace_kv(chunk));
        } else {
            out.push(chunk);
        }
    }
    out
}

fn split_whitespace_kv(chunk: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = chunk.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        if in_quote.is_some() && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        match (in_quote, bytes[i]) {
            (Some(q), b) if b == q => in_quote = None,
            (None, b'\'' | b'"') => in_quote = Some(bytes[i]),
            (None, b) if b.is_ascii_whitespace() => {
                if let Some(slice) = chunk.get(start..i) {
                    let trimmed = slice.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed);
                    }
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(slice) = chunk.get(start..) {
        let trimmed = slice.trim();
        if !trimmed.is_empty() {
            out.push(trimmed);
        }
    }
    out
}

fn unquote_comment_val(val: &str) -> String {
    let val = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')).unwrap_or(val);
    let val = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(val);
    // Url-encoded `%2F` / `%3A` in OpenTelemetry SqlCommenter values; replace backticks with single quotes so markdown code spans never break.
    val.replace("\\'", "'")
        .replace("\\\"", "\"")
        .replace("%2F", "/")
        .replace("%2f", "/")
        .replace("%3A", ":")
        .replace("%3a", ":")
        .replace('`', "'")
}

fn split_file_and_line(token: &str) -> (&str, Option<&str>) {
    if token.contains("://") || token.starts_with("//") {
        return (token, None);
    }
    let bytes = token.as_bytes();
    let search_from =
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/') {
            3
        } else {
            0
        };
    if let Some(rel_colon) = token[search_from..].find(':') {
        let colon = search_from + rel_colon;
        let head = &token[..colon];
        let rest = &token[colon + 1..];
        let line_part = rest.split(':').next().unwrap_or(rest);
        if !line_part.is_empty() && line_part.chars().all(|c| c.is_ascii_digit()) {
            return (head, Some(rest));
        }
    }
    (token, None)
}

fn has_source_extension(path: &str) -> bool {
    if path.contains("://") || path.starts_with("//") {
        return false;
    }
    let (file_part, _) = split_file_and_line(path);
    let Some((stem, ext)) = file_part.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "py"
            | "rb"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "go"
            | "java"
            | "kt"
            | "cs"
            | "php"
            | "ex"
            | "exs"
            | "scala"
            | "sql"
            | "c"
            | "cc"
            | "cpp"
            | "h"
    )
}

fn is_file_line_token(token: &str) -> bool {
    let (file_part, Some(_line)) = split_file_and_line(token) else {
        return false;
    };
    !file_part.is_empty() && has_source_extension(file_part)
}

/// Whether every lexical reading has the directive's unquoted clause and hint keyword.
pub fn has_compilation_directive(text: &str, grammar: &GrammarProfile, directive: &CompilationDirective) -> bool {
    let Ok(readings) = readings_for_grammar(text, grammar) else { return false };
    readings.iter().all(|tokens| {
        tokens.iter().enumerate().any(|(i, t)| {
            if !matches!(t, Token::Word(w) if w.eq_ignore_ascii_case(directive.clause))
                || tokens.get(i + 1) != Some(&Token::Punct('('))
            {
                return false;
            }
            let mut depth = 1;
            for at in i + 2..tokens.len() {
                if depth == 1
                    && matches!(tokens[at], Token::Word(w) if w.eq_ignore_ascii_case(directive.word))
                    && matches!(tokens[at - 1], Token::Punct('(' | ','))
                    && matches!(tokens.get(at + 1), Some(Token::Punct(',' | ')')))
                {
                    return true;
                }
                match tokens[at] {
                    Token::Punct('(') => depth += 1,
                    Token::Punct(')') => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            false
        })
    })
}
