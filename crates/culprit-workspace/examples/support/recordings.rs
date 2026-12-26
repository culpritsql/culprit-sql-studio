//! The folder with the recordings that a program renews. Whoever starts it names the folder, so a program never writes into
//! the checkout in which somebody happened to build it. `dev/refresh-demo.py` does that.
use std::path::PathBuf;

pub fn folder() -> PathBuf {
    let named = std::env::args_os().nth(1).map(PathBuf::from);
    named.filter(|folder| folder.is_dir()).unwrap_or_else(|| {
        eprintln!("Name the folder with the recordings, such as `fixtures`. This program reads and writes there.");
        std::process::exit(2)
    })
}
