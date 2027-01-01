//! Many random histories of a server, for the reads of its event files.
use super::{played::Kind, walk::Walk};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

/// Where a read left off, without what isn't known.
pub fn brief(walk: &Walk) -> String {
    let all = format!("{walk:?}").replace("Stretch {", "\n      Stretch {");
    all.split(", ").filter(|part| !part.ends_with(": None")).collect::<Vec<_>>().join(", ")
}

/// Plays so many histories on each kind of server, and those that went wrong before. Names all that go wrong: one cause can
/// break many of them, and two causes look alike as long as only the first one is named.
pub fn none_goes_wrong<F: Future<Output = ()>>(
    on_linux: u64,
    on_others: u64,
    before: &[(Kind, u64)],
    play: impl Fn(u64, Kind) -> F + Sync,
) {
    let on = |kind, histories: u64| (0..histories).map(move |history| (kind, history));
    let others = on(Kind::Windows, on_others).chain(on(Kind::WithoutAList, on_others));
    let histories: Vec<_> = before.iter().copied().chain(on(Kind::Linux, on_linux)).chain(others).collect();
    let next = AtomicUsize::new(0);
    let wrong = Mutex::new(Vec::new());
    let play_them = || {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        while let Some((nth, (kind, history))) = histories.iter().enumerate().nth(next.fetch_add(1, Ordering::Relaxed))
        {
            let played = catch_unwind(AssertUnwindSafe(|| runtime.block_on(play(*history, *kind))));
            if let Err(stopped) = played {
                let said = stopped.downcast_ref::<String>().cloned().unwrap_or_default();
                wrong.lock().unwrap().push((nth, format!("history {history}, {kind:?}: {said}")));
            }
        }
    };
    thread::scope(|scope| {
        for _ in 0..thread::available_parallelism().map_or(1, |all| all.get().min(4)) {
            scope.spawn(play_them);
        }
    });
    let mut wrong = wrong.into_inner().unwrap();
    wrong.sort();
    let named: Vec<_> = wrong.into_iter().map(|(_, said)| said).collect();
    assert!(named.is_empty(), "{} of {} histories are wrong:\n{}", named.len(), histories.len(), named.join("\n"));
}
