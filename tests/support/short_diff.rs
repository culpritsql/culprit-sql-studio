//! What changed between a recorded output and the output now, short enough to read in a failing test.

/// Changed lines shown on a mismatch, before "and N more".
const SHOWN: usize = 40;
const CONTEXT: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Same(usize, usize),
    Del(usize),
    Ins(usize),
}

/// Lines of `a` and `b` matched up: the common start and end as they are, the middle by its longest common
/// subsequence (or, when that would take too much memory, all of `a`'s middle out and `b`'s in).
fn script(a: &[&str], b: &[&str]) -> Vec<Op> {
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (am, bm) = (&a[start..a.len() - end], &b[start..b.len() - end]);
    let mut ops: Vec<Op> = (0..start).map(|i| Op::Same(i, i)).collect();
    let (n, m) = (am.len(), bm.len());
    if n * m <= 4_000_000 {
        // lcs[i * (m + 1) + j]: the longest common subsequence of am[i..] and bm[j..].
        let mut lcs = vec![0u32; (n + 1) * (m + 1)];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i * (m + 1) + j] = if am[i] == bm[j] {
                    lcs[(i + 1) * (m + 1) + j + 1] + 1
                } else {
                    lcs[(i + 1) * (m + 1) + j].max(lcs[i * (m + 1) + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && am[i] == bm[j] {
                ops.push(Op::Same(start + i, start + j));
                (i, j) = (i + 1, j + 1);
            } else if j == m || (i < n && lcs[(i + 1) * (m + 1) + j] >= lcs[i * (m + 1) + j + 1]) {
                ops.push(Op::Del(start + i));
                i += 1;
            } else {
                ops.push(Op::Ins(start + j));
                j += 1;
            }
        }
    } else {
        ops.extend((start..start + n).map(Op::Del));
        ops.extend((start..start + m).map(Op::Ins));
    }
    ops.extend((0..end).map(|k| Op::Same(a.len() - end + k, b.len() - end + k)));
    ops
}

/// The first changes from `old` (the recording) to `new` (the output now), unified-style: each hunk headed by the
/// section it is in (the last line above it that starts with `section`), `SHOWN` changed lines at most.
pub fn short_diff(old: &str, new: &str, section: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let ops = script(&a, &b);
    let changed: Vec<usize> = (0..ops.len()).filter(|&k| !matches!(ops[k], Op::Same(..))).collect();
    let mut out = format!("--- accepted ({} lines)\n+++ now ({} lines)\n", a.len(), b.len());
    let mut shown = 0;
    let mut k = 0;
    while k < changed.len() && shown < SHOWN {
        // A hunk: this change, the ones within twice the context of it, and the context around them.
        let first = changed[k];
        let mut last = first;
        while k + 1 < changed.len() && changed[k + 1] <= last + 2 * CONTEXT + 1 {
            k += 1;
            last = changed[k];
        }
        k += 1;
        let (from, to) = (first.saturating_sub(CONTEXT), (last + CONTEXT + 1).min(ops.len()));
        // Where the hunk starts in each file: the lines of each the ops before it went through.
        let ai = ops[..from].iter().filter(|op| !matches!(op, Op::Ins(_))).count();
        let bj = ops[..from].iter().filter(|op| !matches!(op, Op::Del(_))).count();
        // The section the first change is in.
        let heading = match ops[first] {
            Op::Del(i) => section_of(&a, i, section),
            Op::Ins(j) => section_of(&b, j, section),
            Op::Same(..) => None,
        };
        out.push_str(&format!("@@ -{} +{} @@", ai + 1, bj + 1));
        if let Some(heading) = heading {
            out.push_str(&format!(" {heading}"));
        }
        out.push('\n');
        for &op in &ops[from..to] {
            let line = match op {
                Op::Same(i, _) => format!(" {}", a[i]),
                Op::Del(i) => format!("-{}", a[i]),
                Op::Ins(j) => format!("+{}", b[j]),
            };
            if !line.starts_with(' ') {
                if shown == SHOWN {
                    break;
                }
                shown += 1;
            }
            out.push_str(&line);
            out.push('\n');
        }
    }
    if changed.len() > shown {
        out.push_str(&format!("… and {} more changed lines\n", changed.len() - shown));
    }
    out
}

/// The line that heads line `at`'s section.
fn section_of<'a>(lines: &[&'a str], at: usize, section: &str) -> Option<&'a str> {
    lines[..=at].iter().rev().find(|l| l.starts_with(section)).copied()
}
