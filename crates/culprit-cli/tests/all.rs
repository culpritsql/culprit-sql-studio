//! Every integration test file in `tests/`, as a module of this one test binary: one link (and one scan of a fresh
//! binary) for all of them. A new file in `tests/` is listed here; `dev/check-boundaries.py` refuses one that isn't.

mod arguments;
mod delivery;
mod leak;
mod native_logs;
mod notify_output;
mod said;
mod storage_errors;
mod workspace;
