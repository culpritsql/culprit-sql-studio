//! Holds each approval of a table against what the measuring script of its engine wrote down.
use super::{Declared, Product};
use culprit_model::releases::Release;
use culprit_protocol::{
    declared_reads::Approval,
    measured_cost::{
        Approved, Measured, entries, fault, mistaken_approvals, statements_fingerprint, without_an_origin,
    },
};
use std::collections::BTreeMap;

/// The fingerprint of what a read sends to a server of this release.
pub fn sends<Server>(product: &Product<Server>, read: &Declared<Server>, release: &Release) -> String {
    statements_fingerprint(&read.statements(&(product.example)(release)).unwrap())
}

/// The file of each release, by the name of the release.
pub fn measured<Server>(product: &Product<Server>, files: &[(&str, &str)]) -> Vec<Measured> {
    let known = |name: &str| *product.releases.iter().find(|release| release.name == name).expect("a known release");
    files.iter().map(|(name, text)| (known(name), serde_json::from_str(text).unwrap())).collect()
}

/// No statement of a read that comes by itself may take longer.
const SLOWEST_MS: u64 = 500;

/// The reads with a slower statement, and where each of them had it.
pub(super) fn too_slow(measured: &[Measured]) -> Vec<(&str, String)> {
    let mut slow = Vec::new();
    for (release, file) in measured {
        for (id, read) in file["reads"].as_object().expect("a file with the reads of an engine") {
            for (size, cost) in read["sizes"].as_object().into_iter().flatten() {
                if let Some(ms) = cost["slowest_ms"].as_u64().filter(|ms| *ms > SLOWEST_MS) {
                    slow.push((id.as_str(), format!("a statement of {ms} ms at {size} on {}", release.name)));
                }
            }
        }
    }
    slow
}

/// Each approval that says something else about its numbers than the files, and each number that belongs to no read or doesn't
/// say where it was measured. Whoever reads the approval of a read with a slow statement sees the reason there.
pub fn mistaken_costs<Server>(
    product: &Product<Server>,
    reads: &[Declared<Server>],
    measured: &[Measured],
) -> Vec<String> {
    let guarded = reads.iter().filter_map(|read| {
        let releases = read.approval.servers()?.among(product.releases);
        Some(Approved {
            id: read.id,
            sends: releases.map(|release| (*release, sends(product, read, release))).collect(),
        })
    });
    let slow = too_slow(measured);
    let mut excused = BTreeMap::<_, Vec<_>>::new();
    for read in reads {
        if let Approval::WithoutNumbers(_, reason) = read.approval
            && !slow.iter().any(|(id, _)| *id == read.id)
        {
            excused.entry(reason).or_default().push(read.id);
        }
    }
    let excused: Vec<_> = excused.iter().map(|(reason, reads)| (*reason, reads.as_slice())).collect();
    let mut mistakes = mistaken_approvals(&guarded.collect::<Vec<_>>(), measured, &excused);
    let gives_no_reason =
        |id: &str| reads.iter().any(|read| read.id == id && matches!(read.approval, Approval::Measured(_)));
    let unexplained = slow.iter().filter(|(id, _)| gives_no_reason(id));
    mistakes.extend(unexplained.map(|(id, slow)| format!("{id} has {slow}, and its approval doesn't say why")));
    for (release, file) in measured {
        let origin = without_an_origin(file).into_iter();
        mistakes.extend(origin.map(|id| format!("{id} doesn't say where its numbers on {} are from", release.name)));
        mistakes.extend(entries(file).iter().filter_map(|(id, entry)| {
            let Some(read) = reads.iter().find(|read| read.id == *id) else {
                return Some(format!("{id} has numbers on {}, and nobody declares it", release.name));
            };
            fault(id, &sends(product, read, release), Some(entry)).map(|fault| format!("{fault}, on {}", release.name))
        }));
    }
    mistakes
}
