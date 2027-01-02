//! Records what the binary is built from. `src/version.rs` shows it.

use std::env;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// What the binary is made of. A change to any of it runs this again.
const SOURCES: [&str; 6] = [
    "build.rs",
    "Cargo.toml",
    "Cargo.lock",
    "src",
    "crates/countersign-core/Cargo.toml",
    "crates/countersign-core/src",
];

fn main() {
    for path in SOURCES {
        println!("cargo::rerun-if-changed={path}");
    }
    let rustc = env::var("RUSTC").expect("cargo sets RUSTC");
    let rustc = output(Command::new(rustc).arg("--version")).expect("rustc tells its version");
    let profile = env::var("PROFILE").expect("cargo sets PROFILE");
    let built = SystemTime::now().duration_since(UNIX_EPOCH);
    let built = built.expect("the clock is past 1970").as_secs();
    let (commit, modified) = commit().unwrap_or_else(|| {
        // `cargo package` leaves this result where the next build of the repository finds it. A file
        // that never exists makes cargo look again.
        println!("cargo::rerun-if-changed=no-commit-found");
        Default::default()
    });
    println!("cargo::rustc-env=COUNTERSIGN_COMMIT={commit}");
    println!("cargo::rustc-env=COUNTERSIGN_MODIFIED={modified}");
    println!("cargo::rustc-env=COUNTERSIGN_PROFILE={profile}");
    println!("cargo::rustc-env=COUNTERSIGN_RUSTC={rustc}");
    println!("cargo::rustc-env=COUNTERSIGN_BUILT={built}");
}

/// The commit with its time in seconds, and whether the sources differ from it.
fn commit() -> Option<(String, bool)> {
    // Unpacked inside another repository, that one's commit says nothing about these sources.
    if !git(&["rev-parse", "--show-prefix"])?.is_empty() {
        return None;
    }
    // Every commit, checkout and reset adds to this log. Without one, cargo runs this every time.
    let log = git(&["rev-parse", "--git-path", "logs/HEAD"])?;
    println!("cargo::rerun-if-changed={log}");
    let commit = git(&["log", "-1", "--no-show-signature", "--format=%H %ct"])?;
    let status = ["--no-optional-locks", "status", "--porcelain", "--"];
    let changes = git(&[&status[..], &SOURCES].concat())?;
    Some((commit, !changes.is_empty()))
}

fn git(args: &[&str]) -> Option<String> {
    let mut git = Command::new("git");
    // A git hook sets these, and they may point at another repository.
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
        git.env_remove(name);
    }
    output(git.args(args))
}

fn output(command: &mut Command) -> Option<String> {
    let out = command.output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| text.trim().to_owned())
}
