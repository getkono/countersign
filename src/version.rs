//! Which build this is, from what `build.rs` recorded.

use std::sync::LazyLock;

use jiff::Timestamp;

/// The version, then a line for each detail of the build. Times are in UTC.
pub static DETAILS: LazyLock<String> = LazyLock::new(|| {
    let modified = env!("COUNTERSIGN_MODIFIED") == "true";
    [
        env!("CARGO_PKG_VERSION").to_owned(),
        format!(
            "commit:  {}",
            commit(env!("COUNTERSIGN_COMMIT"), modified)
                .as_deref()
                .unwrap_or("unknown")
        ),
        format!("profile: {}", env!("COUNTERSIGN_PROFILE")),
        format!("rustc:   {}", env!("COUNTERSIGN_RUSTC")),
        format!(
            "built:   {}",
            time(env!("COUNTERSIGN_BUILT"))
                .map_or_else(|| "unknown".to_owned(), |time| time.to_string())
        ),
    ]
    .join("\n")
});

/// `recorded` is a hash and a time, or empty for a build that found no commit.
fn commit(recorded: &str, modified: bool) -> Option<String> {
    let (hash, seconds) = recorded.split_once(' ')?;
    let time = time(seconds)?.strftime("%Y-%m-%dT%H:%M:%S");
    let modified = if modified {
        ", with uncommitted changes"
    } else {
        ""
    };
    Some(format!("{hash} ({time}){modified}"))
}

fn time(seconds: &str) -> Option<Timestamp> {
    Timestamp::from_second(seconds.parse().ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::commit;

    #[test]
    fn a_commit_is_shown_with_its_time_and_whether_the_build_matches_it() {
        let clean = "20ddd0171 (2026-12-24T03:24:20)";
        let shown = |modified| commit("20ddd0171 1798082660", modified);
        assert_eq!(shown(false).as_deref(), Some(clean));
        let modified = format!("{clean}, with uncommitted changes");
        assert_eq!(shown(true), Some(modified));
        assert_eq!(commit("", false), None);
    }
}
