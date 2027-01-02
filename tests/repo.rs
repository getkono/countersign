//! Real repositories, real `git`, real `ssh-keygen`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use countersign::tui::{AMBER, Action, App, Flow, GREEN, RED, State as Doing};
use countersign_core::audit::{self, Report, State};
use countersign_core::config::{CONFIG, Config, LISTS, RECORDS, SIGNERS, Tier};
use countersign_core::git::{Behind, Repo};
use countersign_core::key::{self, Key};
use countersign_core::record::{self, Body, Kind, Pin};
use countersign_core::signers::{rotation, today};
use countersign_core::trust::{Memory, VARIABLE};
use jiff::{SignedDuration, Timestamp};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::style::Color;
use tempfile::TempDir;

const FILES: &str =
    "version = 1\n\n[files]\n'a/' = 'locked'\n'a/Cargo.toml' = 'warn'\n'b/' = 'open'\n";

/// What a list of signers starts with.
const LIST: &str = "version = 2\nrepository = '0123456789abcdef0123456789abcdef'\n";
const ID: &str = "0123456789abcdef0123456789abcdef";

struct Fixture {
    dir: TempDir,
}

fn both(test: impl Fn(&Fixture)) {
    for format in ["sha1", "sha256"] {
        test(&Fixture::new(format));
    }
}

fn run(dir: &Path, program: &str, args: &[&str]) -> Output {
    let out = Command::new(program)
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

impl Fixture {
    /// Two locked files, one warn-only and one open, with nothing signed.
    fn new(format: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("repo")).unwrap();
        let new = Self { dir };
        new.git(&[
            "init",
            "-q",
            "-b",
            "master",
            &format!("--object-format={format}"),
        ]);
        for key in ["alice", "bob"] {
            let args = [
                "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", key, "-f", key,
            ];
            run(new.dir.path(), "ssh-keygen", &args);
        }
        new.write("a/one.rs", "fn one() {}\n");
        new.write("a/two.rs", "fn two() {}\n");
        new.write("a/Cargo.toml", "[package]\n");
        new.write("b/other.rs", "fn other() {}\n");
        new.write(CONFIG, FILES);
        new.write(SIGNERS, &new.signer("alice"));
        new.commit("first");
        new
    }

    /// The same, with everything audited by alice and committed.
    fn audited(format: &str) -> Self {
        let new = Self::new(format);
        new.sign_all("alice");
        new.commit("audit");
        new
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("repo")
    }

    fn repo(&self) -> Repo {
        Repo { root: self.root() }
    }

    fn key(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The lines about one signer who may sign everything.
    fn signer(&self, name: &str) -> String {
        format!("[signer.{name}]\nkeys = ['{}']\n", self.public(name))
    }

    /// The key as the list has it.
    fn public(&self, name: &str) -> String {
        Key::read(&self.key(name)).unwrap().line().to_owned()
    }

    fn fingerprint(&self, name: &str) -> String {
        Key::read(&self.key(name)).unwrap().fingerprint().to_owned()
    }

    fn git(&self, args: &[&str]) {
        run(&self.root(), "git", args);
    }

    /// A list of signers gets its start here, unless it has one.
    fn write(&self, path: &str, text: &str) {
        let start = if path == SIGNERS && !text.contains("version = ") {
            LIST
        } else {
            ""
        };
        let text = format!("{start}{text}");
        let path = self.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
    }

    fn try_report(&self) -> anyhow::Result<Report> {
        let config = Config::parse(&fs::read_to_string(self.root().join(CONFIG))?)?;
        audit::report(&self.repo(), &config, "HEAD")
    }

    fn report(&self) -> Report {
        self.try_report().unwrap()
    }

    fn sign(&self, key: &str, kind: Kind, paths: &[&str]) {
        let report = self.report();
        let files: Vec<_> = report
            .files
            .iter()
            .filter(|file| paths.contains(&file.entry.path.as_str()))
            .collect();
        let reason = (kind != Kind::Audit).then(|| "urgent".to_owned());
        let body = report.body(kind, reason, &files);
        // Any key may sign here: refusing the wrong ones is what the tests look at.
        record::sign(&self.repo(), &self.key(key), &body, |_| true).unwrap();
    }

    /// An audit of `a/one.rs` by `key`, whose clock says `created`.
    fn sign_as(&self, key: &str, created: Timestamp) {
        let report = self.report();
        let mut files = report.files.iter();
        let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
        let mut body = report.body(Kind::Audit, None, &[file]);
        body.created = created;
        record::sign(&self.repo(), &self.key(key), &body, |_| true).unwrap();
    }

    /// A record countersign itself would not write, with a valid signature.
    fn write_record(&self, key: &str, path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        let _ = fs::remove_file(path.with_extension("toml.sig"));
        let (key, path) = (self.key(key), path.to_str().unwrap());
        let key = key.to_str().unwrap();
        let args = ["-q", "-Y", "sign", "-n", "countersign", "-f", key, path];
        run(&self.root(), "ssh-keygen", &args);
    }

    fn sign_all(&self, key: &str) {
        let report = self.report();
        let waiting: Vec<&str> = report
            .files
            .iter()
            .filter(|file| file.needs_review())
            .map(|file| file.entry.path.as_str())
            .collect();
        self.sign(key, Kind::Audit, &waiting);
    }

    fn waiting(&self) -> Vec<String> {
        let report = self.report();
        let files = report.files.iter().filter(|file| file.blocks());
        files.map(|file| file.entry.path.clone()).collect()
    }

    fn cli(&self, args: &[&str]) -> (i32, String) {
        self.cli_with(&std::env::var("PATH").unwrap(), args)
    }

    /// The same, finding other programs in `path`.
    fn cli_with(&self, path: &str, args: &[&str]) -> (i32, String) {
        if !self.state().exists() {
            self.trust();
        }
        let out = self
            .program(&self.root())
            .args(args)
            .env("PATH", path)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    }

    /// The program in `folder`, on a computer that has only the memory of this fixture.
    fn program(&self, folder: &Path) -> Command {
        let mut program = Command::new(env!("CARGO_BIN_EXE_countersign"));
        program.current_dir(folder).env_remove(VARIABLE);
        program.env_remove("SSH_AUTH_SOCK");
        program.env("XDG_STATE_HOME", self.dir.path().join("state"));
        program
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state/countersign/trust")
    }

    fn memory(&self) -> Memory {
        Memory::at(self.state())
    }

    /// Trust the signers as they are, when somebody has signed the list.
    fn trust(&self) {
        if let Ok(report) = self.try_report()
            && !report.changes.is_empty()
        {
            self.memory().accept(&self.repo(), &report).unwrap();
        }
    }

    /// Make the blob ID of `old` give back `new` from now on, as a collision would.
    fn collide(&self, old: &str, new: &str) {
        let id = |text: &str| {
            let file = self.dir.path().join("content");
            fs::write(&file, text).unwrap();
            let args = ["hash-object", "-w", "--no-filters", file.to_str().unwrap()];
            let out = run(&self.root(), "git", &args).stdout;
            String::from_utf8(out).unwrap().trim().to_owned()
        };
        self.git(&["replace", "-f", &id(old), &id(new)]);
    }

    /// Move everything that is committed to a new repository with another kind of blob ID, history included.
    fn move_to(&self, format: &str) {
        let (new, stream) = (self.dir.path().join("new"), self.dir.path().join("stream"));
        let format = format!("--object-format={format}");
        let args = ["init", "-q", "-b", "master", &format, "new"];
        run(self.dir.path(), "git", &args);
        let all = run(&self.root(), "git", &["fast-export", "--all"]).stdout;
        fs::write(&stream, all).unwrap();
        let import = Command::new("git")
            .current_dir(&new)
            .args(["fast-import", "--quiet"])
            .stdin(fs::File::open(&stream).unwrap())
            .status();
        assert!(import.unwrap().success());
        fs::remove_dir_all(self.root()).unwrap();
        fs::rename(new, self.root()).unwrap();
        self.git(&["reset", "-q", "--hard"]);
    }

    /// Sign every record again after `change` to its text.
    fn rewrite_records(&self, change: impl Fn(&str) -> String) {
        for path in self.records() {
            if path.extension().unwrap() == "toml" {
                let text = fs::read_to_string(&path).unwrap();
                self.write_record("alice", &path, &change(&text));
            }
        }
    }

    fn records(&self) -> Vec<PathBuf> {
        let dir = fs::read_dir(self.root().join(RECORDS)).unwrap();
        dir.map(|file| file.unwrap().path()).collect()
    }
}

#[test]
fn nothing_passes_until_signed() {
    both(|repo| {
        assert_eq!(repo.waiting(), [CONFIG, SIGNERS, "a/one.rs", "a/two.rs"]);
        assert_eq!(repo.cli(&["check"]).0, 1);
        assert_eq!(repo.cli(&["check", "--report"]).0, 0);
        repo.sign_all("alice");
        assert_eq!(repo.waiting(), [""; 0]);
        assert_eq!(repo.cli(&["check"]).0, 0);
    });
}

#[test]
fn an_edit_blocks_and_undoing_it_does_not() {
    for format in ["sha1", "sha256"] {
        let repo = Fixture::audited(format);
        repo.write("a/one.rs", "fn one() { evil() }\n");
        repo.commit("edit");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        repo.write("a/one.rs", "fn one() {}\n");
        repo.commit("undo");
        assert_eq!(repo.waiting(), [""; 0]);
    }
}

/// The text of a record made before records named a SHA-256.
fn without_sha256(text: &str) -> String {
    let lines = text.lines().filter(|line| !line.starts_with("sha256 = "));
    lines.flat_map(|line| [line, "\n"]).collect()
}

#[test]
fn other_content_under_the_same_blob_id_blocks() {
    both(|repo| {
        repo.sign_all("alice");
        assert_eq!(repo.cli(&["check"]).0, 0);
        repo.collide("fn one() {}\n", "fn won() {}\n");
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("changed  a/one.rs"), "{said}");
        // What was audited is not here to compare with, so the file is shown whole.
        let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        assert!(shown.contains("fn won() {}"), "{shown}");
        assert!(!shown.contains("since last audit"), "{shown}");

        repo.sign("alice", Kind::Waive, &["a/one.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);
        // Withdrawing one of the two leaves the other audited.
        repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        repo.git(&["replace", "-d", &blob_of(repo, "a/one.rs")]);
        assert_eq!(repo.waiting(), [""; 0]);
    });
}

fn blob_of(repo: &Fixture, path: &str) -> String {
    let report = repo.report();
    let mut files = report.files.iter();
    let file = files.find(|file| file.entry.path == path).unwrap();
    file.entry.blob.clone()
}

#[test]
fn a_record_with_the_wrong_sha256_covers_nothing() {
    both(|repo| {
        repo.sign("alice", Kind::Audit, &[CONFIG, SIGNERS, "a/two.rs"]);
        let others = repo.records();
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);
        let mut records = repo.records().into_iter();
        let one = records
            .find(|path| !others.contains(path) && path.extension().unwrap() == "toml")
            .unwrap();
        let text = fs::read_to_string(&one).unwrap();
        let wrong = format!("sha256 = \"{}\"\n", "0".repeat(64));
        repo.write_record("alice", &one, &(without_sha256(&text) + &wrong));
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        assert_eq!(repo.cli(&["check"]).0, 1);
    });
}

#[test]
fn records_without_a_sha256_stop_counting_and_are_listed() {
    both(|repo| {
        repo.sign_all("alice");
        repo.rewrite_records(without_sha256);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert_eq!(repo.waiting(), [CONFIG, SIGNERS, "a/one.rs", "a/two.rs"]);
        assert!(said.contains("refused  record "), "{said}");
        assert!(
            said.contains("does not cover 5 of its 5 files, for lack of a SHA-256"),
            "{said}"
        );
        repo.sign_all("alice");
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");
    });
}

#[test]
fn a_record_without_a_sha256_still_covers_a_submodule() {
    let repo = Fixture::new("sha1");
    let link = |digit: &str| {
        let link = format!("160000,{},a/sub", digit.repeat(40));
        repo.git(&["update-index", "--add", "--cacheinfo", &link]);
        repo.git(&["commit", "-q", "-m", "link"]);
    };
    link("1");
    repo.sign("alice", Kind::Audit, &["a/sub"]);
    repo.rewrite_records(without_sha256);
    // It counts for nothing until the list of signers is signed again.
    assert!(repo.waiting().contains(&"a/sub".to_owned()));
    repo.sign(
        "alice",
        Kind::Audit,
        &[CONFIG, SIGNERS, "a/one.rs", "a/two.rs"],
    );
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("refused"), "{said}");
    link("2");
    assert_eq!(repo.waiting(), ["a/sub"]);
}

#[test]
fn a_malformed_blob_id_does_not_confuse_the_others() {
    both(|repo| {
        repo.sign_all("alice");
        let named = format!("blob = \"{}\"", blob_of(repo, "a/one.rs"));
        // Git would take this for two IDs, and answer twice, before it gets to any other.
        repo.rewrite_records(|text| {
            assert!(text.contains(&named));
            text.replace(&named, r#"blob = "0\n0""#)
        });
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
    });
}

#[test]
fn a_withdrawal_holds_without_a_sha256() {
    let repo = Fixture::new("sha1");
    repo.sign_all("alice");
    let audits = repo.records();
    repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
    let mut records = repo.records().into_iter();
    let path = records
        .find(|path| !audits.contains(path) && path.extension().unwrap() == "toml")
        .unwrap();
    let text = fs::read_to_string(&path).unwrap();
    repo.write_record("alice", &path, &without_sha256(&text));
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("withdrawn  a/one.rs"), "{said}");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_baseline_that_is_not_what_was_audited_is_not_compared_with() {
    let repo = Fixture::audited("sha1");
    repo.write("a/one.rs", "fn one() { changed() }\n");
    repo.commit("edit");
    repo.collide("fn one() {}\n", "fn won() {}\n");
    let report = repo.report();
    let mut files = report.files.iter();
    let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
    assert!(matches!(file.state, State::Changed { base: None, .. }));
    let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    assert!(shown.contains("changed()"), "{shown}");
    assert!(!shown.contains("won()"), "{shown}");
}

#[test]
fn an_approved_list_of_signers_with_other_content_is_not_a_pass() {
    let repo = shared();
    assert_eq!(repo.cli(&["check"]).0, 0);
    let list = |name| format!("{LIST}{}", repo.signer(name));
    repo.collide(&list("alice"), &list("bob"));
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 2, "{said}");
    assert!(
        said.contains("is not the .countersign/signers.toml that was signed"),
        "{said}"
    );
}

/// A test for a repository that moves to another kind of blob ID, in both directions.
fn moving(test: impl Fn(Fixture, &str)) {
    for (from, to) in [("sha1", "sha256"), ("sha256", "sha1")] {
        test(Fixture::audited(from), to);
    }
}

#[test]
fn audits_outlive_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        // Two lists that are not there any more, and one that is.
        let [alice, bob] = ["alice", "bob"].map(|name| repo.signer(name));
        for list in [format!("{alice}{bob}"), format!("{bob}{alice}# 3\n")] {
            repo.write(SIGNERS, &list);
            repo.sign("alice", Kind::Audit, &[SIGNERS]);
            repo.commit("list");
        }
        let before = blob_of(&repo, "a/one.rs");
        repo.move_to(to);
        assert_ne!(blob_of(&repo, "a/one.rs").len(), before.len());
        assert_eq!(repo.waiting(), [""; 0]);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");
        assert!(!said.contains("refused"), "{said}");
        assert_eq!(repo.report().changes.len(), 3);
        let (code, said) = repo.cli(&["log"]);
        assert_eq!(code, 0, "{said}");

        // What was audited there is what a change is compared with.
        let now = blob_of(&repo, "a/one.rs");
        repo.write("a/one.rs", "fn one() { changed() }\n");
        repo.commit("edit");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        let report = repo.report();
        let mut files = report.files.iter();
        let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
        assert_eq!(file.base(), Some(&*now));
        let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        assert!(shown.contains("-fn one() {}"), "{shown}");
        let (_, said) = repo.cli(&["diff", "a/one.rs"]);
        assert!(said.contains("-fn one() {}"), "{said}");
        repo.sign("bob", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.cli(&["check"]).0, 0);
    });
}

#[test]
fn the_signers_can_change_after_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        let [alice, bob] = ["alice", "bob"].map(|name| repo.signer(name));
        repo.write(SIGNERS, &format!("{alice}{bob}"));
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
        repo.commit("list");
        repo.move_to(to);
        // This list is from before the move. Its change names the old ID, and the SHA-256 that settles it.
        repo.write(SIGNERS, &bob);
        let report = repo.report();
        let mut files = report.files.iter();
        let file = files.find(|file| file.entry.path == SIGNERS).unwrap();
        let base = repo.repo().blob(file.base().unwrap()).unwrap();
        assert_eq!(base, format!("{LIST}{alice}{bob}").as_bytes());
        // What the change does is told from that list too: alice loses her key, and bob gains nothing.
        let app = &mut App::new(repo.repo(), repo.report(), "HEAD");
        let shown = screen_of(app, 200, 40);
        assert!(shown.contains("- alice, everything"), "{shown}");
        assert!(!shown.contains("+ bob, everything"), "{shown}");
        repo.sign("bob", Kind::Audit, &[SIGNERS]);
        repo.commit("drop");
        repo.sign_all("bob");
        repo.commit("audit again");
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");
        assert_eq!(repo.report().changes.len(), 3);
        // Without the copies, git still has the lists.
        fs::remove_dir_all(repo.root().join(".countersign/lists")).unwrap();
        assert_eq!(repo.report().changes.len(), 3);

        // Without the history, the copies are all there is.
        repo.git(&["checkout", "-q", "--", ".countersign/lists"]);
        repo.git(&["checkout", "-q", "--orphan", "alone"]);
        repo.commit("everything");
        repo.git(&["branch", "-q", "-D", "master"]);
        assert_eq!(repo.report().changes.len(), 3);
        fs::remove_dir_all(repo.root().join(".countersign/lists")).unwrap();
        repo.commit("no copies");
        repo.git(&["checkout", "-q", "--orphan", "bare"]);
        repo.commit("everything else");
        repo.git(&["branch", "-q", "-D", "alone"]);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 2, "{said}");
    });
}

#[test]
fn files_in_equal_folders_are_shown_after_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        for path in ["a/x/one", "a/x/two", "a/y/one", "a/y/two"] {
            repo.write(path, &format!("old {}\n", &path[4..]));
        }
        repo.commit("equal folders");
        repo.sign_all("alice");
        repo.commit("audit");
        repo.move_to(to);
        // One file of each, so that neither folder alone has the old content of both.
        for path in ["a/x/one", "a/y/two"] {
            repo.write(path, "new\n");
        }
        repo.commit("edit");
        // What `git log` prints for a person must not get in the way.
        for setting in ["log.follow", "log.showSignature", "diff.renames"] {
            repo.git(&["config", setting, "true"]);
        }
        repo.git(&["config", "log.showRoot", "false"]);
        repo.git(&["config", "color.ui", "always"]);
        assert_eq!(repo.waiting(), ["a/x/one", "a/y/two"]);
        let app = &mut App::new(repo.repo(), repo.report(), "HEAD");
        let shown = screen(app);
        assert!(shown.contains("-old one"), "{shown}");
        press(app, "n");
        let shown = screen(app);
        assert!(shown.contains("-old two"), "{shown}");
    });
}

#[test]
fn content_that_only_a_merge_has_is_found_after_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        // Merges alone bring it in and take it away again.
        let merge = |text: &str| {
            repo.git(&["checkout", "-q", "-B", "side"]);
            repo.write("b/other.rs", text);
            repo.commit("side");
            repo.git(&["checkout", "-q", "master"]);
            repo.git(&["merge", "-q", "--no-ff", "--no-commit", "side"]);
            repo.write("a/one.rs", text);
            repo.commit("merge");
        };
        merge("fn merged() {}\n");
        repo.sign_all("alice");
        repo.commit("audit");
        repo.move_to(to);
        merge("fn later() {}\n");
        let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        assert!(shown.contains("-fn merged() {}"), "{shown}");
    });
}

#[cfg(unix)]
#[test]
fn earlier_lists_are_read_from_their_copies_after_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
        repo.commit("list");
        repo.move_to(to);
        repo.trust();
        // A git that tells when it searches the history.
        let searched = repo.key("searched");
        let script = format!(
            "case \" $* \" in *' --full-history '*) : > '{}';; esac\n",
            searched.display()
        );
        let path = programs(&repo, "telling", &[("git", script + &real("git"))]);
        let (code, said) = repo.cli_with(&path, &["check"]);
        assert_eq!(code, 0, "{said}");
        assert!(!searched.exists());

        // A copy that is not what its name says does not count, but the history still has the list.
        for copy in fs::read_dir(repo.root().join(LISTS)).unwrap() {
            fs::write(copy.unwrap().path(), "version = 2\n").unwrap();
        }
        let (code, said) = repo.cli_with(&path, &["check"]);
        assert_eq!(code, 0, "{said}");
        assert!(searched.exists());
    });
}

#[test]
fn a_list_signed_before_a_move_to_another_kind_of_blob_id_must_be_committed() {
    moving(|repo, to| {
        repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
        // The move takes only what is committed along, so the rest is carried over by hand.
        let (ours, kept) = (repo.root().join(".countersign"), repo.key("kept"));
        fs::rename(&ours, &kept).unwrap();
        repo.move_to(to);
        fs::remove_dir_all(&ours).unwrap();
        fs::rename(&kept, &ours).unwrap();
        assert_eq!(repo.waiting(), [""; 0]);
        let drop = ["drop", "bob", "--yes"];
        let (code, said) = asked(&repo, ".", "signer", &drop, "");
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("Commit it first"), "{said}");
        repo.commit("list");
        let (code, said) = asked(&repo, ".", "signer", &drop, "");
        assert_eq!(code, 0, "{said}");
    });
}

#[test]
fn a_move_to_another_kind_of_blob_id_approves_nothing_new() {
    // Content that was not audited, a record without a SHA-256, and one with the wrong one.
    let wrong = |text: &str| without_sha256(text) + &format!("sha256 = \"{}\"\n", "0".repeat(64));
    for change in [str::to_owned as fn(&str) -> String, without_sha256, wrong] {
        let repo = Fixture::new("sha1");
        repo.sign("alice", Kind::Audit, &[CONFIG, SIGNERS, "a/two.rs"]);
        let others = repo.records();
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        let mut records = repo.records().into_iter();
        let one = records
            .find(|path| !others.contains(path) && path.extension().unwrap() == "toml")
            .unwrap();
        let text = fs::read_to_string(&one).unwrap();
        let changed = change(&text);
        repo.write_record("alice", &one, &changed);
        if changed == text {
            repo.write("a/one.rs", "fn one() { evil() }\n");
        }
        repo.commit("audit");
        repo.move_to("sha256");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        assert_eq!(repo.cli(&["check"]).0, 1);
    }
}

#[test]
fn a_withdrawal_outlives_a_move_to_another_kind_of_blob_id() {
    for change in [str::to_owned as fn(&str) -> String, without_sha256] {
        let repo = Fixture::audited("sha1");
        let audits = repo.records();
        repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
        let mut records = repo.records().into_iter();
        let path = records
            .find(|path| !audits.contains(path) && path.extension().unwrap() == "toml")
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        repo.write_record("alice", &path, &change(&text));
        repo.commit("withdraw");
        repo.move_to("sha256");
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("withdrawn  a/one.rs"), "{said}");
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);
    }
}

#[test]
fn a_removed_file_is_shown_after_a_move_to_another_kind_of_blob_id() {
    moving(|repo, to| {
        fs::remove_file(repo.root().join("a/one.rs")).unwrap();
        repo.commit("remove");
        repo.move_to(to);
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        assert!(shown.contains("-fn one() {}"), "{shown}");
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.cli(&["check"]).0, 0);
    });
}

#[test]
fn a_submodule_needs_an_audit_after_a_move_to_another_kind_of_blob_id() {
    let repo = Fixture::new("sha1");
    let link = |digits: usize| {
        let link = format!("160000,{},a/sub", "1".repeat(digits));
        repo.git(&["update-index", "--add", "--cacheinfo", &link]);
        repo.git(&["commit", "-q", "-m", "link"]);
    };
    link(40);
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
    // Git moves a submodule only together with the repository it is from.
    repo.git(&["reset", "-q", "--hard", "HEAD^"]);
    repo.commit("audit");
    repo.move_to("sha256");
    link(64);
    assert_eq!(repo.waiting(), ["a/sub"]);
}

#[test]
fn a_change_of_the_signers_names_the_sha256_of_the_list_before() {
    both(|repo| {
        repo.sign_all("alice");
        repo.commit("audit");
        let before = repo.repo().worktree_entry(SIGNERS).unwrap().unwrap();
        let others = repo.records();
        repo.write(
            SIGNERS,
            &format!("{}{}", repo.signer("alice"), repo.signer("bob")),
        );
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
        repo.commit("list");
        let mut records = repo.records().into_iter();
        let path = records
            .find(|path| !others.contains(path) && path.extension().unwrap() == "toml")
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let named = format!("base_sha256 = \"{}\"\n", before.sha256.unwrap());
        assert!(
            text.contains(&named) && text.contains("version = 3"),
            "{text}"
        );
        assert_eq!(repo.cli(&["check"]).0, 0);

        // Another list with the same blob ID is not the one it was compared with.
        let other = format!("base_sha256 = \"{}\"\n", "0".repeat(64));
        repo.write_record("alice", &path, &text.replace(&named, &other));
        assert_eq!(repo.report().changes.len(), 1);
        assert_eq!(repo.waiting(), [SIGNERS]);
        // Records from before this was named still count.
        let old = text
            .replace(&named, "")
            .replace("version = 3", "version = 2");
        repo.write_record("alice", &path, &old);
        assert_eq!(repo.report().changes.len(), 2);
        assert_eq!(repo.waiting(), [""; 0]);
        // It means nothing in an older format, or without the blob ID.
        let base = format!("base = \"{}\"\n", before.blob);
        assert!(text.contains(&base));
        for bad in [
            text.replace("version = 3", "version = 2"),
            text.replace(&base, ""),
        ] {
            repo.write_record("alice", &path, &bad);
            check_shows(repo, 1, "names the SHA-256 of what was before");
        }
    });
}

#[test]
fn many_files_are_read_at_once() {
    let repo = Fixture::new("sha256");
    // More IDs than a pipe holds, and one file that is more than a pipe holds too.
    for index in 0..1500 {
        repo.write(&format!("a/many/{index}.rs"), &format!("// {index}\n"));
    }
    repo.write("a/large.rs", &"// line\n".repeat(100_000));
    repo.commit("add many");
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn new_moved_and_deleted_files() {
    let repo = Fixture::audited("sha256");
    repo.write("a/deep/new.rs", "\n");
    repo.git(&["mv", "a/one.rs", "a/renamed.rs"]);
    repo.commit("add and move");
    assert_eq!(
        repo.waiting(),
        ["a/deep/new.rs", "a/one.rs", "a/renamed.rs"]
    );
    let report = repo.report();
    let gone = report.files.iter().filter(|file| file.gone);
    let gone: Vec<&str> = gone.map(|file| file.entry.path.as_str()).collect();
    assert_eq!(gone, ["a/one.rs"]);
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_removal_blocks_until_signed_or_waived() {
    for kind in [Kind::Audit, Kind::Waive] {
        both(|repo| {
            repo.sign_all("alice");
            repo.git(&["rm", "-q", "a/one.rs"]);
            repo.commit("delete");
            let (code, said) = repo.cli(&["check"]);
            assert_eq!(code, 1, "{said}");
            assert!(said.contains("removed  a/one.rs  (last audited"), "{said}");
            assert_eq!(repo.cli(&["check", "--report"]).0, 0);

            // A key off the list cannot approve a removal either.
            repo.sign("bob", kind, &["a/one.rs"]);
            assert_eq!(repo.cli(&["check"]).0, 1);

            repo.sign("alice", kind, &["a/one.rs"]);
            let (code, said) = repo.cli(&["check"]);
            assert_eq!(code, 0, "{said}");
            let waived = said.contains("waived   a/one.rs  (removed; alice");
            assert_eq!(waived, kind == Kind::Waive, "{said}");
        });
    }
}

#[test]
fn undoing_an_unsigned_removal_needs_nothing() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("undo");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_file_that_returns_after_a_signed_removal_needs_review() {
    for kind in [Kind::Audit, Kind::Waive] {
        let repo = Fixture::audited("sha256");
        repo.git(&["rm", "-q", "a/one.rs"]);
        repo.commit("delete");
        repo.sign("alice", kind, &["a/one.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);

        repo.write("a/one.rs", "fn one() {}\n");
        repo.commit("bring it back as it was");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        let said = screen(&mut app);
        assert!(said.contains("Same content as the last audit"), "{said}");
        repo.sign_all("alice");
        assert_eq!(repo.waiting(), [""; 0]);

        // The earlier removal does not cover a later one.
        repo.git(&["rm", "-q", "a/one.rs"]);
        repo.commit("delete again");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
    }
}

#[test]
fn removing_a_file_that_was_only_waived_blocks() {
    let repo = Fixture::audited("sha256");
    repo.write("a/three.rs", "fn three() {}\n");
    repo.commit("add");
    repo.sign("alice", Kind::Waive, &["a/three.rs"]);
    repo.git(&["rm", "-q", "a/three.rs"]);
    repo.commit("delete");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("removed  a/three.rs  (no audit of it counts)"),
        "{said}"
    );
}

#[test]
fn a_removal_outlives_the_key_that_audited_the_file() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    repo.write(SIGNERS, &repo.signer("bob"));
    repo.commit("hand over");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.sign("bob", Kind::Audit, &[CONFIG, "a/Cargo.toml", "a/two.rs"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("removed  a/one.rs  (no audit of it counts)"),
        "{said}"
    );
    let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    assert!(shown.contains("fn one() {}"), "{shown}");

    // Alice may no longer approve it, and what she once recorded still approves nothing.
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("bring it back");
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

/// Everything audited while both alice and bob may sign.
fn shared() -> Fixture {
    let repo = Fixture::audited("sha256");
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.commit("add bob");
    repo.sign_all("alice");
    repo
}

fn drop_bob(repo: &Fixture) {
    repo.write(SIGNERS, &repo.signer("alice"));
    repo.commit("drop bob");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
}

#[test]
fn an_old_removal_does_not_cover_a_file_a_dropped_key_saw_return() {
    for removal in [Kind::Audit, Kind::Waive] {
        for seen in [Kind::Audit, Kind::Waive] {
            let repo = shared();
            repo.git(&["rm", "-q", "a/one.rs"]);
            repo.commit("delete");
            repo.sign("alice", removal, &["a/one.rs"]);
            repo.write("a/one.rs", "fn one() { returned() }\n");
            repo.commit("bring it back");
            repo.sign("bob", seen, &["a/one.rs"]);
            repo.git(&["rm", "-q", "a/one.rs"]);
            repo.commit("delete again");
            assert_eq!(repo.waiting(), ["a/one.rs"]);

            drop_bob(&repo);
            let (code, said) = repo.cli(&["check"]);
            assert_eq!(code, 1, "{said}");
            assert!(said.contains("removed  a/one.rs"), "{said}");
            let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
            assert!(shown.contains("returned()"), "{shown}");

            // What bob saw ends the removal but approves nothing.
            repo.write("a/one.rs", "fn one() { returned() }\n");
            repo.commit("bring it back again");
            assert_eq!(repo.waiting(), ["a/one.rs"]);
            repo.git(&["rm", "-q", "a/one.rs"]);
            repo.commit("delete for good");
            repo.sign("alice", removal, &["a/one.rs"]);
            assert_eq!(repo.waiting(), [""; 0]);
        }
    }
}

#[test]
fn an_old_audit_does_not_cover_a_file_a_dropped_key_saw_gone() {
    let repo = shared();
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("bring it back as it was");
    assert_eq!(repo.waiting(), ["a/one.rs"]);

    drop_bob(&repo);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_removal_shows_and_records_what_was_last_there() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { waived() }\n");
    repo.commit("edit");
    repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    let blob = |report: &Report| {
        let mut files = report.files.iter();
        let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
        file.entry.blob.clone()
    };
    let waived = blob(&repo.report());
    // A key that may not sign does not decide what is shown.
    repo.write("a/one.rs", "fn one() { stranger() }\n");
    repo.commit("edit again");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);

    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    let report = repo.report();
    let gone = report.files.iter().find(|file| file.gone).unwrap();
    let body = report.body(Kind::Audit, None, &[gone]);
    assert_eq!(body.removed[0].base, waived);
    let said = screen(&mut App::new(repo.repo(), report, "HEAD"));
    assert!(said.contains("waived()"), "{said}");
}

#[test]
fn a_broken_record_cannot_hide_a_removal() {
    for signed in [true, false] {
        let repo = Fixture::new("sha256");
        repo.sign("alice", Kind::Audit, &[CONFIG, SIGNERS, "a/two.rs"]);
        let others = repo.records();
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        let records = repo.records();
        let toml = records
            .iter()
            .find(|path| !others.contains(path) && path.extension().unwrap() == "toml")
            .unwrap();
        let sig = toml.with_extension("toml.sig");
        fs::remove_file(&sig).unwrap();
        if signed {
            repo.write_record("alice", toml, "not a record");
        }
        repo.git(&["rm", "-q", "a/one.rs"]);
        repo.commit("delete");
        // No file is left to say so: only the record itself blocks.
        assert_eq!(repo.waiting(), [""; 0]);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("problem  record "), "{said}");
        assert_eq!(said.contains("missing or invalid signature"), !signed);
    }
}

/// `a/one.rs` audited as it was, then as fixed, with the first version withdrawn by `key`.
fn withdrawn_by(repo: &Fixture, key: &str) {
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    repo.sign(key, Kind::Withdraw, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_withdrawn_version_blocks_after_a_revert_until_audited_again() {
    both(|repo| {
        repo.sign_all("alice");
        repo.commit("audit");
        withdrawn_by(repo, "alice");
        repo.commit("sign");
        assert_eq!(repo.cli(&["check"]).0, 0);

        repo.git(&["revert", "--no-edit", "HEAD~1"]);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("withdrawn  a/one.rs  (alice, "), "{said}");
        assert!(said.contains(": urgent)"), "{said}");
        assert_eq!(repo.cli(&["check", "--report"]).0, 0);
        assert!(repo.cli(&["notice"]).1.contains("a/one.rs"));

        // The review compares it with the audited fix, and says why it blocks.
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        let shown = screen(&mut app);
        for part in [
            "⊘ one.rs",
            "since last audit",
            "fixed()",
            "withdrawn by alice",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }

        // A waiver does not bring it back, nor does an audit by a key off the list.
        repo.sign("alice", Kind::Waive, &["a/one.rs"]);
        repo.sign("bob", Kind::Audit, &["a/one.rs"]);
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");
    });
}

#[test]
fn withdrawing_what_is_there_now_blocks_at_once() {
    let repo = Fixture::audited("sha256");
    repo.sign("alice", Kind::Withdraw, &["a/one.rs", "a/Cargo.toml"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("withdrawn  a/one.rs"), "{said}");
    assert!(
        said.contains("warning  a/Cargo.toml  (withdrawn; alice"),
        "{said}"
    );
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "n");
    let shown = screen(&mut app);
    assert!(shown.contains("fn one() {}"), "{shown}");

    // It names one content, so a change to it is only a change.
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    let (_, said) = repo.cli(&["check"]);
    assert!(said.contains("changed  a/one.rs"), "{said}");
}

#[test]
fn a_clock_that_runs_behind_does_not_reorder_records() {
    let repo = Fixture::audited("sha256");
    repo.sign_as("alice", Timestamp::now() + SignedDuration::from_hours(24));
    repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_withdrawal_at_the_same_instant_as_an_audit_blocks() {
    let repo = Fixture::audited("sha256");
    // Nothing can be dated later than this.
    repo.sign_as("alice", Timestamp::MAX);
    // Named to sort after the withdrawal, so that only the kinds can put them in order.
    let mut records = repo.records().into_iter();
    let latest = |path: &PathBuf| path.to_str().unwrap().contains("/9999");
    let old = records.find(latest).unwrap().with_extension("");
    let old = old.with_extension("toml");
    let text = fs::read_to_string(&old).unwrap();
    fs::remove_file(old.with_extension("toml.sig")).unwrap();
    fs::remove_file(&old).unwrap();
    repo.write_record("alice", &old.with_file_name("z.toml"), &text);
    repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn an_audit_under_another_mode_does_not_lift_a_withdrawal() {
    let repo = Fixture::audited("sha256");
    repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
    repo.git(&["update-index", "--chmod=+x", "a/one.rs"]);
    repo.git(&["commit", "-q", "-m", "chmod"]);
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
    repo.git(&["update-index", "--chmod=-x", "a/one.rs"]);
    repo.git(&["commit", "-q", "-m", "undo"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("withdrawn  a/one.rs"), "{said}");
}

#[test]
fn the_control_files_can_be_withdrawn_and_audited_again() {
    let repo = Fixture::audited("sha256");
    repo.sign("alice", Kind::Withdraw, &[CONFIG, SIGNERS]);
    assert_eq!(repo.waiting(), [CONFIG, SIGNERS]);
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn a_withdrawal_ends_an_earlier_waiver_too() {
    let repo = Fixture::audited("sha256");
    repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn dropping_a_key_does_not_bring_back_what_it_withdrew() {
    let repo = shared();
    withdrawn_by(&repo, "bob");
    drop_bob(&repo);
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("undo the fix");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("withdrawn  a/one.rs  (SHA256:"), "{said}");
}

#[test]
fn a_withdrawal_does_not_undo_a_signed_removal() {
    let repo = Fixture::audited("sha256");
    let audited = repo.report();
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    // The review no longer lists the file, so this is a withdrawal made in another clone.
    let mut files = audited.files.iter();
    let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
    let body = audited.body(Kind::Withdraw, Some("bad".to_owned()), &[file]);
    record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("bring it back");
    assert!(repo.cli(&["check"]).1.contains("withdrawn  a/one.rs"));
}

#[test]
fn a_record_from_another_repository_does_not_count() {
    let (one, two) = (Fixture::audited("sha256"), Fixture::new("sha256"));
    for name in ["alice", "alice.pub"] {
        fs::copy(one.key(name), two.key(name)).unwrap();
    }
    let other = LIST.replace("0123", "3210");
    two.write(SIGNERS, &format!("{other}{}", two.signer("alice")));
    two.sign_all("alice");
    two.commit("audit");
    assert_eq!(two.waiting(), [""; 0]);

    // The same content and the same removal, signed by the same key, but not for this repository.
    one.write("a/one.rs", "fn one() { 1 }\n");
    one.git(&["rm", "-q", "a/two.rs"]);
    one.commit("edit");
    let old = one.records();
    one.sign_all("alice");
    assert_eq!(one.waiting(), [""; 0]);
    two.write("a/one.rs", "fn one() { 1 }\n");
    two.git(&["rm", "-q", "a/two.rs"]);
    two.commit("edit");
    for path in one.records().iter().filter(|path| !old.contains(path)) {
        let to = two.root().join(RECORDS).join(path.file_name().unwrap());
        fs::copy(path, to).unwrap();
    }
    assert_eq!(two.waiting(), ["a/one.rs", "a/two.rs"]);
    check_shows(&two, 1, "made for another repository");
}

#[test]
fn the_id_of_a_repository_cannot_change() {
    let repo = Fixture::audited("sha256");
    let other = LIST.replace("0123", "3210");
    repo.write(SIGNERS, &format!("{other}{}", repo.signer("alice")));
    for _ in 0..2 {
        assert_eq!(repo.waiting(), [SIGNERS]);
        check_shows(&repo, 1, "is for another repository. Put back");
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
    }
    // Nor does a record for the new one count, and a new first signature is one too many.
    let file = |report: &Report| {
        let mut files = report.files.iter();
        files.find(|f| f.entry.path == SIGNERS).unwrap().clone()
    };
    let mut report = repo.report();
    for base in [report.signers_base.clone(), None] {
        report.signers_base = base;
        let mut body = report.body(Kind::Audit, None, &[&file(&report)]);
        body.repository = Some(ID.replace("0123", "3210"));
        record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
        assert!(repo.cli(&["check"]).0 > 0);
    }
    check_shows(&repo, 2, "more than one first signature");
}

#[test]
fn a_record_of_the_first_format_approves_nothing() {
    let repo = Fixture::audited("sha256");
    repo.rewrite_records(|text| {
        let text = text.replace("version = 2", "version = 1");
        text.replace(&format!("repository = \"{ID}\"\n"), "")
    });
    assert_eq!(repo.waiting(), [CONFIG, SIGNERS, "a/one.rs", "a/two.rs"]);
    check_shows(
        &repo,
        1,
        "made by 0.1.0-rc.4 or older, which names no repository",
    );
    repo.sign_all("alice");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_withdrawal_that_says_too_little_blocks() {
    let repo = Fixture::audited("sha256");
    let path = repo.root().join(RECORDS).join("odd.toml");
    let head =
        "version = 2\nrepository = 'x'\nkind = 'withdraw'\ncreated = '2026-01-01T00:00:00Z'\n";
    let file = "[[file]]\npath = 'a/one.rs'\nmode = '100644'\nblob = '1'\n";
    for text in [
        format!("{head}{file}"),
        format!("{head}reason = ' '\n{file}"),
        format!("{head}reason = 'bad'\n"),
        format!("{head}reason = 'bad'\n{file}[[removed]]\npath = 'a/two.rs'\nbase = '1'\n"),
    ] {
        repo.write_record("alice", &path, &text);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(
            said.contains("record odd: a withdrawal must name"),
            "{said}"
        );
    }
    repo.write_record("alice", &path, &format!("{head}reason = 'bad'\n{file}"));
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_record_in_a_later_format_is_not_a_pass() {
    let repo = Fixture::audited("sha256");
    let path = repo.root().join(RECORDS).join("later.toml");
    for text in [
        "version = 4\n",
        "version = 4\nkind = 'later'\ncreated = 'never'\n[[else]]\nx = 1\n",
    ] {
        repo.write_record("alice", &path, text);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("record later is format 4"), "{said}");
    }
    // Without a format it is no record at all, which is known, so it blocks.
    repo.write_record("alice", &path, "kind = 'audit'\n");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("problem  record later"), "{said}");
}

#[test]
fn a_removal_under_warn_is_reported_and_never_blocks() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/Cargo.toml"]);
    repo.commit("delete");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("warning  a/Cargo.toml  (removed, last audited"),
        "{said}"
    );
}

#[test]
fn opening_a_removed_file_needs_a_signature() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.write(CONFIG, &format!("{FILES}'a/one.rs' = 'open'\n"));
    repo.commit("delete and ignore");
    assert_eq!(repo.waiting(), [CONFIG]);
    assert_eq!(repo.cli(&["check"]).0, 1);
}

#[test]
fn a_mode_change_blocks() {
    let repo = Fixture::audited("sha256");
    repo.git(&["update-index", "--chmod=+x", "a/one.rs"]);
    repo.git(&["commit", "-q", "-m", "chmod"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn open_and_warn_files_never_block() {
    let repo = Fixture::audited("sha256");
    repo.write("b/other.rs", "changed\n");
    repo.write("a/Cargo.toml", "[package]\nname = 'x'\n");
    repo.commit("edit");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("warning  a/Cargo.toml"), "{said}");
}

#[test]
fn a_warn_file_that_was_never_audited_is_reported() {
    let repo = Fixture::new("sha256");
    repo.sign(
        "alice",
        Kind::Audit,
        &[CONFIG, SIGNERS, "a/one.rs", "a/two.rs"],
    );
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("warning  a/Cargo.toml  (never audited)"),
        "{said}"
    );
}

#[test]
fn generated_files_are_left_to_other_tools() {
    let config = format!("{FILES}'a/Cargo.lock' = 'generated'\n");
    let repo = Fixture::new("sha256");
    repo.write(".countersign/config.toml", &config);
    repo.write("a/Cargo.lock", "pinned\n");
    repo.commit("lock");
    repo.sign_all("alice");
    assert!(!repo.report().blocked());
    repo.write("a/Cargo.lock", "swapped\n");
    repo.commit("update");
    let report = repo.report();
    assert!(!report.blocked());
    let lock = report
        .files
        .iter()
        .find(|file| file.entry.path == "a/Cargo.lock");
    assert!(!lock.unwrap().needs_review());
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("Not covered: generated files (1)."), "{said}");
}

#[test]
fn squashing_the_audited_commit_away_changes_nothing() {
    let repo = Fixture::new("sha256");
    repo.git(&["checkout", "-q", "-b", "lane"]);
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("wip");
    repo.sign_all("alice");
    repo.commit("audit");
    repo.git(&["checkout", "-q", "master"]);
    repo.git(&["merge", "-q", "--squash", "lane"]);
    repo.commit("squashed");
    repo.git(&["branch", "-q", "-D", "lane"]);
    assert_eq!(repo.waiting(), [""; 0]);
}

/// `a/one.rs` with 40 lines, of which each branch changed one and signed the result: `x` the first
/// line, and `y`, which is checked out, the last.
fn audited_on_two_branches(format: &str) -> Fixture {
    let repo = Fixture::new(format);
    repo.write("a/one.rs", &forty_lines("// 1", "// 40"));
    repo.commit("long");
    repo.sign_all("alice");
    repo.commit("audit");
    for (branch, first, last) in [("x", "// x", "// 40"), ("y", "// 1", "// y")] {
        repo.git(&["checkout", "-q", "-b", branch, "master"]);
        repo.write("a/one.rs", &forty_lines(first, last));
        repo.commit("edit");
        assert_eq!(repo.waiting(), ["a/one.rs"]);
        repo.sign_all("alice");
        repo.commit("audit");
        assert_eq!(repo.cli(&["check"]).0, 0);
    }
    repo
}

fn forty_lines(first: &str, last: &str) -> String {
    format!("{first}\n{}{last}\n", "// same\n".repeat(38))
}

/// Merge `x` as `how` says, with `a/one.rs` as `kept` has it, or else as Git combines the two.
fn merge_x(repo: &Fixture, how: &str, kept: Option<&str>) {
    // This fails on a conflict.
    repo.git(&["merge", "-q", how, "x"]);
    if let Some(branch) = kept {
        repo.git(&["checkout", "-q", branch, "--", "a/one.rs"]);
    }
    repo.commit("merge");
    let parents = run(&repo.root(), "git", &["log", "-1", "--format=%P"]).stdout;
    let parents = String::from_utf8(parents).unwrap();
    let expected = if how == "--squash" { 1 } else { 2 };
    assert_eq!(parents.split_whitespace().count(), expected);
}

#[test]
fn a_merge_that_combines_two_audited_versions_needs_a_new_audit() {
    for format in ["sha1", "sha256"] {
        for how in ["--no-commit", "--squash"] {
            let repo = audited_on_two_branches(format);
            merge_x(&repo, how, None);
            let merged = fs::read_to_string(repo.root().join("a/one.rs")).unwrap();
            assert_eq!(merged, forty_lines("// x", "// y"));

            let (code, said) = repo.cli(&["check"]);
            assert_eq!(code, 1, "{how}: {said}");
            assert!(said.contains("changed  a/one.rs"), "{how}: {said}");
            assert_eq!(repo.waiting(), ["a/one.rs"]);
            repo.sign_all("alice");
            assert_eq!(repo.cli(&["check"]).0, 0);
        }
    }
}

#[test]
fn a_merge_that_leaves_what_one_side_signed_needs_nothing() {
    for format in ["sha1", "sha256"] {
        for how in ["--no-commit", "--squash"] {
            for kept in ["x", "y"] {
                let repo = audited_on_two_branches(format);
                merge_x(&repo, how, Some(kept));
                let (code, said) = repo.cli(&["check"]);
                assert_eq!(code, 0, "{how}, {kept}: {said}");
                assert_eq!(repo.waiting(), [""; 0]);
            }
        }
    }
}

#[test]
fn a_waiver_covers_one_version_and_is_never_the_baseline() {
    let repo = Fixture::audited("sha256");
    let audited = repo.report();
    let audited = &audited
        .files
        .iter()
        .find(|f| f.entry.path == "a/one.rs")
        .unwrap()
        .entry
        .blob;
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
    assert!(repo.cli(&["check"]).1.contains("waived   a/one.rs"));

    repo.write("a/one.rs", "fn one() { 2 }\n");
    repo.commit("edit again");
    let report = repo.report();
    let file = report
        .files
        .iter()
        .find(|file| file.entry.path == "a/one.rs")
        .unwrap();
    assert_eq!(file.base(), Some(audited.as_str()));
}

#[test]
fn a_tampered_record_does_not_count() {
    let repo = Fixture::audited("sha256");
    let records = repo.records();
    let record = records
        .iter()
        .find(|path| path.extension().unwrap() == "toml")
        .unwrap();
    let text = fs::read_to_string(record).unwrap();
    fs::write(record, text.replace("a/one.rs", "a/won.rs")).unwrap();
    let report = repo.report();
    assert!(report.blocked());
    assert!(report.problems[0].contains("invalid signature"));
}

#[test]
fn records_that_do_not_count_are_listed_in_the_order_of_their_folder() {
    let repo = Fixture::audited("sha256");
    let is_toml = |path: &PathBuf| path.extension().is_some_and(|ext| ext == "toml");
    let signed = repo.records().into_iter().find(is_toml).unwrap();
    let text = fs::read_to_string(&signed).unwrap();
    for number in 0..24 {
        let path = signed.with_file_name(format!("{number}.toml"));
        fs::write(&path, format!("{text}# {number}\n")).unwrap();
        // Without a signature there is nothing to run, so these are done sooner.
        if number % 2 == 0 {
            fs::copy(
                signed.with_extension("toml.sig"),
                path.with_extension("toml.sig"),
            )
            .unwrap();
        }
    }
    let listed = repo.records().into_iter();
    let expected: Vec<String> = listed
        .filter(|path| is_toml(path) && *path != signed)
        .map(|path| {
            let id = path.file_stem().unwrap().to_str().unwrap().to_owned();
            format!("record {id}: missing or invalid signature")
        })
        .collect();
    assert_eq!(expected.len(), 24);
    assert_eq!(repo.report().problems, expected);
    assert_eq!(repo.cli(&["check"]).0, 1);
}

/// A folder with a script for each program, to use as the whole `PATH`.
#[cfg(unix)]
fn programs(repo: &Fixture, name: &str, scripts: &[(&str, String)]) -> String {
    let dir = repo.dir.path().join(name);
    fs::create_dir(&dir).unwrap();
    for (program, script) in scripts {
        fs::write(repo.key("script"), format!("#!/bin/sh\n{script}\n")).unwrap();
        // Written by another process, because a file still open for writing, which a test that starts
        // a program just then can cause, does not run.
        let to = dir.join(program);
        let args = ["-m", "755", "script", to.to_str().unwrap()];
        run(repo.dir.path(), "install", &args);
    }
    dir.to_str().unwrap().to_owned()
}

/// A line of a script that runs the real `program`.
#[cfg(unix)]
fn real(program: &str) -> String {
    let path = std::env::var("PATH").unwrap();
    format!("PATH='{path}' exec {program} \"$@\"")
}

#[cfg(unix)]
#[test]
fn only_signing_needs_ssh_keygen() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    let path = programs(&repo, "lacking", &[("git", real("git"))]);
    for (command, code) in [("check", 1), ("notice", 0), ("log", 0)] {
        let (exit, said) = repo.cli_with(&path, &[command]);
        assert_eq!(exit, code, "{said}");
        assert!(said.contains("a/one.rs"), "{command}: {said}");
    }
    let key = repo.key("alice");
    let args = ["init", "--key", key.to_str().unwrap(), "--user", "alice"];
    let (code, said) = repo.cli_with(&path, &args);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("could not run ssh-keygen"), "{said}");
}

/// An SSH agent that runs as long as this does.
#[cfg(unix)]
struct Agent {
    socket: PathBuf,
    process: std::process::Child,
}

#[cfg(unix)]
impl Agent {
    fn start(repo: &Fixture) -> Self {
        let socket = repo.key("agent");
        let mut process = Command::new("ssh-agent");
        process.arg("-D").arg("-a").arg(&socket);
        let process = process.stdout(Stdio::null()).spawn().unwrap();
        for _ in 0..500 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { socket, process }
    }

    /// Hand over the key `name`, so that only its public half is left in a file.
    fn take(&self, repo: &Fixture, name: &str) {
        let added = Command::new("ssh-add")
            .arg("-q")
            .arg(repo.key(name))
            .env("SSH_AUTH_SOCK", &self.socket)
            .status();
        assert!(added.unwrap().success());
        fs::remove_file(repo.key(name)).unwrap();
    }

    /// Run `init` with the public half of alice's key, finding other programs in `path`.
    fn init(&self, repo: &Fixture, path: &str) -> (i32, String) {
        let key = repo.key("alice.pub");
        let out = repo
            .program(&repo.root())
            .args(["init", "--user", "alice", "--key"])
            .arg(key)
            .env("SSH_AUTH_SOCK", &self.socket)
            .env("PATH", path)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    }
}

#[cfg(unix)]
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[cfg(unix)]
#[test]
fn a_key_that_only_an_agent_holds_signs_without_ssh_keygen() {
    for args in [["-t", "ecdsa", "-b", "384"], ["-t", "rsa", "-b", "2048"]] {
        let repo = Fixture::new("sha256");
        for half in ["alice", "alice.pub"] {
            fs::remove_file(repo.key(half)).unwrap();
        }
        let new = [&["-q", "-N", "", "-f", "alice"], &args[..]].concat();
        run(repo.dir.path(), "ssh-keygen", &new);
        let agent = Agent::start(&repo);
        agent.take(&repo, "alice");
        let path = programs(&repo, "lacking", &[("git", real("git"))]);
        let (code, said) = agent.init(&repo, &path);
        assert_eq!(code, 0, "{said}");
    }
}

#[cfg(unix)]
#[test]
fn a_key_that_nothing_here_can_use_is_named_with_what_to_do() {
    let repo = Fixture::new("sha256");
    fs::remove_file(repo.root().join(SIGNERS)).unwrap();
    let agent = Agent::start(&repo);
    agent.take(&repo, "bob");
    // As a TPM keeps it.
    fs::write(repo.key("alice"), "-----BEGIN TSS2 PRIVATE KEY-----\n").unwrap();
    let path = std::env::var("PATH").unwrap();
    let (code, said) = agent.init(&repo, &path);
    assert_eq!(code, 2, "{said}");
    let why = format!(
        "the SSH agent at {} holds 1 keys, but not this one",
        agent.socket.display()
    );
    assert!(said.contains(&why), "{said}");
    assert!(said.contains("Add the key to the agent"), "{said}");
    assert!(!repo.root().join(SIGNERS).exists());

    let key = repo.key("alice.pub");
    let args = ["init", "--key", key.to_str().unwrap(), "--user", "alice"];
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("$SSH_AUTH_SOCK names no SSH agent"), "{said}");

    // Nor does a record stay behind without its signature, which would block.
    let report = repo.report();
    let files: Vec<_> = report.files.iter().collect();
    let body = report.body(Kind::Audit, None, &files);
    assert!(record::sign(&repo.repo(), &key, &body, |_| true).is_err());
    assert!(!repo.root().join(RECORDS).exists());
}

#[cfg(unix)]
#[test]
fn a_private_half_in_a_file_signs_when_no_agent_answers() {
    let repo = Fixture::new("sha256");
    let mut agent = Agent::start(&repo);
    let path = std::env::var("PATH").unwrap();
    assert_eq!(agent.init(&repo, &path).0, 0);
    // What is left of an agent that is gone.
    agent.process.kill().unwrap();
    agent.process.wait().unwrap();
    let (code, said) = agent.init(&repo, &path);
    assert_eq!(code, 0, "{said}");
    fs::remove_file(repo.key("alice")).unwrap();
    let (code, said) = agent.init(&repo, &path);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("could not reach the SSH agent at"), "{said}");
}

#[test]
fn the_public_half_of_a_tpm_key_is_found_beside_it() {
    let repo = Fixture::new("sha256");
    let alice = repo.fingerprint("alice");
    let key = repo.key("alice.tpm");
    fs::write(&key, "-----BEGIN TSS2 PRIVATE KEY-----\n").unwrap();
    assert_eq!(Key::read(&key).unwrap().fingerprint(), alice);
    // One with the whole name goes first.
    fs::copy(repo.key("bob.pub"), repo.key("alice.tpm.pub")).unwrap();
    assert_eq!(
        Key::read(&key).unwrap().fingerprint(),
        repo.fingerprint("bob")
    );
}

#[cfg(unix)]
#[test]
fn the_program_that_git_signs_with_signs_here_too() {
    let repo = Fixture::new("sha256");
    fs::rename(repo.key("alice"), repo.key("vault")).unwrap();
    // It has the private half somewhere else, and takes only what git gives it.
    let vault = repo.key("vault");
    let script = format!(
        "[ \"$1 $2 $3 $5\" = '-Y sign -n -f' ] || exit 1\nPATH='{}' exec ssh-keygen -q -Y sign -n \"$4\" -f '{}' \"$7\"",
        std::env::var("PATH").unwrap(),
        vault.display()
    );
    let folder = programs(&repo, "own", &[("vault-sign", script)]);
    let key = repo.key("alice.pub");
    let args = ["init", "--key", key.to_str().unwrap(), "--user", "alice"];
    assert_eq!(repo.cli(&args).0, 2);
    let program = format!("{folder}/vault-sign");
    repo.git(&["config", "gpg.ssh.program", &program]);
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 0, "{said}");
    repo.sign("alice.pub", Kind::Audit, &["a/one.rs"]);

    fs::remove_file(&vault).unwrap();
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 2, "{said}");
    let why = format!("{program} did not sign with");
    assert!(said.contains(&why), "{said}");
}

#[test]
fn a_key_off_the_list_does_not_count() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    assert!(repo.report().refused[0].contains("may not sign"));
}

/// Alice signs for everything and bob only for `a/two.rs`, with everything audited by alice.
fn limited() -> Fixture {
    let repo = Fixture::new("sha256");
    let areas = "[areas]\ntwo = ['a/two.rs']\n";
    repo.write(CONFIG, &format!("{FILES}{areas}"));
    let bob = repo.signer("bob") + "only = ['two']\n";
    repo.write(SIGNERS, &(repo.signer("alice") + &bob));
    repo.sign_all("alice");
    repo.commit("audit");
    assert_eq!(repo.waiting(), [""; 0]);
    repo
}

#[test]
fn a_limited_signer_signs_for_their_area_and_nothing_else() {
    let repo = limited();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    for kind in [Kind::Audit, Kind::Waive] {
        repo.sign("bob", kind, &["a/one.rs", "a/two.rs"]);
        assert_eq!(repo.waiting(), ["a/one.rs"]);
    }
    let said = repo.cli(&["check"]).1;
    assert!(said.contains(": bob may not sign for a/one.rs\n"), "{said}");
    // Nor that one is gone.
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    // But anybody may ask for another look.
    repo.sign("bob", Kind::Withdraw, &["a/two.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs", "a/two.rs"]);
}

#[test]
fn a_limited_signer_cannot_lift_the_limit() {
    let repo = limited();
    // By the list, by the area, or by opening what is locked.
    let all = repo.signer("alice") + &repo.signer("bob");
    let config = config_of(&repo);
    for (path, text) in [
        (SIGNERS, all),
        (CONFIG, config.replace("a/two.rs", "/")),
        (CONFIG, config.replace("'locked'", "'open'")),
    ] {
        let old = fs::read_to_string(repo.root().join(path)).unwrap();
        repo.write(path, &text);
        repo.sign("bob", Kind::Audit, &[path]);
        repo.sign("bob", Kind::Waive, &[path]);
        assert!(repo.waiting().contains(&path.to_owned()), "{text}");
        assert_eq!(repo.cli(&["check"]).0, 1);
        repo.write(path, &old);
        repo.sign_all("alice");
        assert_eq!(repo.waiting(), [""; 0]);
    }
}

#[test]
fn an_area_that_nobody_defined_blocks() {
    let repo = limited();
    repo.write(CONFIG, FILES);
    repo.sign_all("alice");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("bob may sign for area `two`, which"),
        "{said}"
    );
}

#[test]
fn the_tui_says_who_may_sign_instead_of_signing_for_nothing() {
    let repo = limited();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let bob = repo.fingerprint("bob");
    press(&mut app, "a");
    let said = app.may_sign(&bob, &app.bodies()).unwrap_err().to_string();
    assert_eq!(
        said,
        "bob may not sign for a/one.rs, only alice. Nothing was signed"
    );
    press(&mut app, "kana");
    app.may_sign(&bob, &app.bodies()).unwrap();
    let said = app.may_sign("SHA256:x", &app.bodies()).unwrap_err();
    assert!(said.to_string().contains("is not in"));
    let (_, said) = repo.cli(&["why", "a/two.rs"]);
    assert!(
        said.ends_with("area: two\nmay sign: alice, bob\n"),
        "{said}"
    );
}

/// Make the key `carol`, or say that this OpenSSH cannot.
fn make_carol(repo: &Fixture, args: &[&str]) -> bool {
    let made = Command::new("ssh-keygen")
        .current_dir(repo.dir.path())
        .args(["-q", "-N", "", "-C", "carol@laptop", "-f", "carol"])
        .args(args)
        .output()
        .unwrap();
    if !made.status.success() {
        eprintln!("skipped {args:?}: this ssh-keygen cannot make one");
    }
    made.status.success()
}

#[test]
fn a_key_that_others_cannot_verify_cannot_be_registered() {
    for (args, refused, record) in [
        (
            &["-t", "rsa", "-b", "1024"][..],
            "it is an RSA key of 1024 bits",
            "an RSA key of 1024 bits",
        ),
        (
            &["-t", "mldsa44-ed25519"],
            "does not accept keys of the kind `ssh-mldsa44-ed25519",
            "a key of the kind ssh-mldsa44-ed25519",
        ),
    ] {
        let repo = Fixture::audited("sha256");
        if !make_carol(&repo, args) {
            continue;
        }
        let line = fs::read_to_string(repo.key("carol.pub")).unwrap();
        for file in ["carol", "carol.pub"] {
            let key = repo.key(file);
            let key = key.to_str().unwrap();
            for args in [
                &["init", "--key", key, "--user", "carol"][..],
                &["signer", "add", "carol", key, "--yes"],
                &["signer", "add", "carol", line.trim(), "--yes"],
            ] {
                let (code, said) = repo.cli(args);
                assert_eq!(code, 2, "{said}");
                assert!(said.contains(refused), "{said}");
            }
        }
        // Nor by hand.
        let words: Vec<&str> = line.split(' ').take(2).collect();
        let carol = format!("[signer.carol]\nkeys = ['{}']\n", words.join(" "));
        let list = fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
        repo.write(SIGNERS, &(list.clone() + &carol));
        check_shows(&repo, 2, refused);

        // A record that it signed is not called wrong, because a later version may know better.
        repo.write(SIGNERS, &list);
        let text = fs::read_to_string(first_record(&repo)).unwrap();
        let path = repo.root().join(RECORDS).join("odd.toml");
        repo.write_record("carol", &path, &text);
        check_shows(&repo, 2, &format!("record odd is signed with {record}"));
    }
}

fn first_record(repo: &Fixture) -> PathBuf {
    let is_toml = |path: &PathBuf| path.extension().is_some_and(|ext| ext == "toml");
    repo.records().into_iter().find(is_toml).unwrap()
}

#[test]
fn a_list_with_fingerprints_counts_only_where_it_was_signed_first() {
    let repo = Fixture::new("sha256");
    let old = |names: &[&str]| {
        let lines = names.iter().map(|name| {
            let key = repo.fingerprint(name);
            format!("[signer.{name}]\nkeys = ['{key}']\n")
        });
        LIST.replace("version = 2", "version = 1") + &lines.collect::<String>()
    };
    repo.write(SIGNERS, &old(&["alice"]));
    check_shows(&repo, 1, "the list of signers has only fingerprints");
    repo.sign_all("alice");
    repo.commit("audit");
    assert_eq!(repo.cli(&["check"]).0, 0);

    // It cannot be changed as it is, by a command or by hand.
    let bob = repo.key("bob");
    let args = ["signer", "add", "bob", bob.to_str().unwrap(), "--yes"];
    let (code, said) = repo.cli(&args);
    assert!(
        code == 2 && said.contains("has only fingerprints"),
        "{said}"
    );
    repo.write(SIGNERS, &old(&["alice", "bob"]));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("add bob");
    check_shows(&repo, 1, "the list of signers has only fingerprints");

    // With whole keys it can, and every audit from before still counts.
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    assert_eq!(repo.waiting(), [SIGNERS]);
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("whole keys");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_certificate_is_no_key() {
    let repo = Fixture::new("sha256");
    let args = ["-q", "-s", "bob", "-I", "alice", "-n", "alice", "alice.pub"];
    run(repo.dir.path(), "ssh-keygen", &args);
    let key = repo.key("alice-cert.pub");
    let (code, said) = repo.cli(&["init", "--key", key.to_str().unwrap(), "--user", "alice"]);
    assert_eq!(code, 2, "{said}");
    assert!(
        said.contains("of the kind `ecdsa-sha2-nistp384-cert-v01@openssh.com`"),
        "{said}"
    );
}

#[test]
fn a_key_of_every_plain_kind_counts() {
    for (args, kind) in [
        (["-t", "ed25519", "-b", "256"], "ssh-ed25519"),
        (["-t", "ecdsa", "-b", "256"], "ecdsa-sha2-nistp256"),
        (["-t", "ecdsa", "-b", "384"], "ecdsa-sha2-nistp384"),
        (["-t", "ecdsa", "-b", "521"], "ecdsa-sha2-nistp521"),
        (["-t", "rsa", "-b", "3072"], "ssh-rsa"),
    ] {
        let repo = Fixture::new("sha256");
        assert!(make_carol(&repo, &args));
        fs::remove_file(repo.root().join(SIGNERS)).unwrap();
        let key = repo.key("carol");
        let args = ["init", "--key", key.to_str().unwrap(), "--user", "carol"];
        let (code, said) = repo.cli(&args);
        let rule = key::Kind::of(kind).unwrap();
        if rule.last < today() {
            assert_eq!(code, 2, "{said}");
            assert!(said.contains("sign nothing new since"), "{said}");
            continue;
        }
        assert_eq!(code, 0, "{said}");
        let is_deprecated = rule.is_deprecated(today());
        assert_eq!(
            said.contains("are deprecated and sign until"),
            is_deprecated
        );
        let list = fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
        assert!(list.contains(&format!("{kind} AAAA")), "{list}");
        assert!(!list.contains("laptop"), "{list}");
        repo.sign_all("carol");
        assert!(repo.waiting().is_empty(), "{:?}", repo.waiting());

        // It is said wherever somebody looks, but blocks nothing yet.
        repo.commit("audit");
        let last = format!("until {}", rule.last);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");
        assert_eq!(
            said.contains(&format!("signs {last}, because")),
            is_deprecated
        );
        let marked = format!("{last}, deprecated");
        let said = repo.cli(&["signer"]).1;
        assert!(said.contains(&last), "{said}");
        assert_eq!(said.contains(&marked), is_deprecated, "{said}");
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        let said = screen_at(&mut app, 250);
        assert_eq!(
            said.contains(&format!("signs {last}, because")),
            is_deprecated
        );
        press(&mut app, "S");
        let said = screen_at(&mut app, 250);
        assert!(said.contains(&last), "{said}");
        assert_eq!(said.contains(&marked), is_deprecated, "{said}");
    }
}

#[test]
fn nothing_counts_from_after_the_last_day_of_a_kind() {
    let repo = shared();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    let end = |time: &str| format!("2032-12-31T{time}Z").parse::<Timestamp>().unwrap();
    repo.sign_as("bob", end("23:59:59") + SignedDuration::from_secs(1));
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    check_shows(&repo, 1, "made after the last day of SHA256:");
    repo.sign_as("bob", end("23:59:59"));
    assert_eq!(repo.waiting(), [""; 0]);

    // Nor can anybody give a key a later day than its kind has.
    for (args, why) in [
        (
            ["signer", "until", "bob", "2033-01-01", "--yes"],
            "none can have a later last day",
        ),
        (
            ["signer", "until", "bob", "2032-12-31", "--yes"],
            "2032-12-31",
        ),
    ] {
        let (code, said) = repo.cli(&args);
        assert_eq!(code == 2, args[3] == "2033-01-01", "{said}");
        assert!(said.contains(why), "{said}");
    }
}

/// Bob audited `a/one.rs` with a key that alice retired later.
fn retired() -> Fixture {
    let repo = shared();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    repo.commit("audit");
    repo.write(SIGNERS, &with_bob_retired(&repo));
    assert_eq!(repo.waiting(), [SIGNERS]);
    repo
}

fn with_bob_retired(repo: &Fixture) -> String {
    let bob = repo.signer("bob").replace("keys", "retired");
    repo.signer("alice") + &bob
}

#[test]
fn a_retired_key_keeps_what_it_signed_and_signs_nothing_new() {
    let repo = retired();
    let list = with_bob_retired(&repo);
    // The review says what will still count.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen_at(&mut app, 240);
    assert!(
        said.contains("of bob is retired. This record of it"),
        "{said}"
    );
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("retire bob");
    assert_eq!(repo.cli(&["check"]).0, 0);

    // Whatever date it gives.
    for (text, created) in [("2", hours_ago(-1)), ("3", hours_ago(1000))] {
        repo.write("a/one.rs", &format!("fn one() {{ {text} }}\n"));
        repo.commit("edit");
        let report = repo.report();
        let file = report.files.iter().find(|f| f.entry.path == "a/one.rs");
        let mut body = report.body(Kind::Audit, None, &[file.unwrap()]);
        body.created = created;
        record::sign(&repo.repo(), &repo.key("bob"), &body, |_| true).unwrap();
        assert_eq!(repo.waiting(), ["a/one.rs"]);
    }
    let said = repo.cli(&["check"]).1;
    assert!(
        said.contains("is retired, and this is not one of its records that still count"),
        "{said}"
    );
    // Nor does it change the list, or say itself what counts.
    repo.write(SIGNERS, &(list.clone() + "# back\n"));
    repo.sign("bob", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), [SIGNERS, "a/one.rs"]);

    // Another change of the list does not let more in.
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("undo");
    assert_eq!(repo.waiting(), [""; 0]);
    log(&repo, 1, &["bob"]);
}

/// Three audits by bob, of whom the first is in the commit `before`, and the last may be by a thief. Returns the
/// ID of each.
fn stolen() -> (Fixture, [String; 3]) {
    let repo = shared();
    for (path, text) in [
        ("a/one.rs", "fn one() { 1 }\n"),
        ("a/two.rs", "fn two() { 2 }\n"),
    ] {
        repo.write(path, text);
    }
    repo.write("a/three.rs", "fn three() {}\n");
    repo.commit("edit");
    let sign = |path: &str| signed_id(&repo, || repo.sign("bob", Kind::Audit, &[path]));
    let one = sign("a/one.rs");
    repo.commit("audit one");
    repo.git(&["tag", "before"]);
    let two = sign("a/two.rs");
    let three = sign("a/three.rs");
    repo.commit("audit more");
    assert_eq!(repo.waiting(), [""; 0]);
    let (code, said) = repo.cli(&["signer", "retire", "bob", "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("countersign signer keep"), "{said}");
    (repo, [one, two, three])
}

#[test]
fn whoever_retires_a_key_chooses_which_records_stay() {
    let (repo, [one, two, three]) = stolen();
    // With nothing but the key it only lists.
    let (code, said) = repo.cli(&["signer", "keep", "bob"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("These 3 records still count:"), "{said}");
    assert!(said.contains(&format!("{one}  audited a/one.rs")), "{said}");

    let keep = ["keep", "bob", "--in", "before"];
    let (code, said) = asked(&repo, ".", "signer", &keep, "n\n");
    assert_eq!(code, 1, "{said}");
    assert_eq!(repo.report().frozen[0].records.len(), 3);
    let (code, said) = asked(&repo, ".", "signer", &keep, "y\n");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("These 2 do not, as chosen here:"), "{said}");
    assert_eq!(repo.report().frozen[0].records.len(), 1);
    // Whoever signs sees both, and nothing is decided before.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen_at(&mut app, 200);
    for part in ["cord of it still counts", "These 2 do not", &three] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert_eq!(repo.waiting(), [SIGNERS]);

    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("retire bob");
    assert_eq!(repo.waiting(), ["a/three.rs", "a/two.rs"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    for id in [&two, &three] {
        assert!(said.contains(&format!("refused  record {id}")), "{said}");
    }
    // The signature decided it, and no choice after that lets more in.
    for who in ["bob", &repo.fingerprint("bob")] {
        let (code, said) = repo.cli(&["signer", "keep", who, "--all", "--yes"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("is retired already"), "{said}");
    }
    fs::remove_dir_all(repo.root().join(".git/countersign")).unwrap();
    assert_eq!(repo.waiting(), ["a/three.rs", "a/two.rs"]);
    // Somebody else may audit them again.
    repo.sign_all("alice");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn records_to_keep_are_named_or_left_out_one_by_one() {
    let (repo, [one, two, three]) = stolen();
    let chosen = |args: &[&str]| {
        let args = [&["signer", "keep", "bob", "--yes"], args].concat();
        let (code, said) = repo.cli(&args);
        assert_eq!(code, 0, "{said}");
        let report = repo.report();
        let kept = report.retiring[0].records.iter();
        let kept = kept.filter(|record| record.counts);
        kept.map(|record| record.id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(chosen(&["--without", &two]), [&*one, &three]);
    assert_eq!(chosen(&[&two]), [&*two]);
    assert_eq!(chosen(&["--in", "before", &three]), [&*one, &three]);
    assert_eq!(
        chosen(&["--in", "HEAD", "--without", &three]),
        [&*one, &two]
    );
    assert_eq!(chosen(&["--all"]), [&*one, &two, &three]);
    assert!(chosen(&["--in", "HEAD~4"]).is_empty());

    for (args, why) in [
        (vec!["bob", "nothing"], "no record nothing"),
        (vec!["bob", "2"], "more than one record"),
        (vec!["bob", "--in", "nowhere"], "git rev-parse"),
        (vec!["alice", "--all"], "no key that is being retired"),
    ] {
        let (code, said) = repo.cli(&[&["signer", "keep"], &args[..]].concat());
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{why}: {said}");
    }
}

#[test]
fn a_record_that_comes_after_the_choice_does_not_count() {
    let (repo, _) = stolen();
    assert_eq!(repo.cli(&["signer", "keep", "bob", "--all", "--yes"]).0, 0);
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    let report = repo.report();
    assert_eq!(report.retiring[0].records.len(), 4);
    assert_eq!(report.frozen[0].records.len(), 3);
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn a_record_with_the_id_of_one_in_the_commit_is_not_kept_for_it() {
    let (repo, [one, ..]) = stolen();
    // The thief has the key, so the signature is good.
    let path = repo.root().join(RECORDS).join(format!("{one}.toml"));
    let text = fs::read_to_string(&path).unwrap();
    repo.write_record("bob", &path, &(text + "\n"));
    let args = ["signer", "keep", "bob", "--in", "before", "--yes"];
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("Nothing it signed counts."), "{said}");
}

#[test]
fn a_choice_is_forgotten_when_the_key_is_retired_again() {
    let (repo, [one, ..]) = stolen();
    let retired = list_of(&repo);
    assert_eq!(repo.cli(&["signer", "keep", "bob", &one, "--yes"]).0, 0);
    repo.git(&["checkout", "--", SIGNERS]);
    assert!(repo.report().retiring.is_empty());
    assert_eq!(repo.cli(&["signer", "retire", "bob", "--yes"]).0, 0);
    assert_eq!(list_of(&repo), retired);
    assert_eq!(repo.report().frozen[0].records.len(), 3);

    // Without the choice all would count, so one that cannot be read is no reason to go on.
    let file = repo.root().join(".git/countersign/keep.toml");
    fs::write(file, "nonsense").unwrap();
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("Delete it and choose again"), "{said}");
}

#[test]
fn a_withdrawal_holds_when_its_record_is_not_kept() {
    let (repo, _) = stolen();
    repo.git(&["checkout", "--", SIGNERS]);
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    repo.sign("bob", Kind::Withdraw, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    assert_eq!(repo.cli(&["signer", "retire", "bob", "--yes"]).0, 0);
    let args = ["signer", "keep", "bob", "--in", "before", "--yes"];
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("(it holds)  withdrawn a/one.rs"), "{said}");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert!(repo.waiting().contains(&"a/one.rs".to_owned()));
}

#[test]
fn a_change_of_the_signers_holds_when_its_record_is_not_kept() {
    let (repo, _) = stolen();
    repo.git(&["checkout", "--", SIGNERS]);
    let args = ["-q", "-t", "ed25519", "-N", "", "-f", "carol"];
    run(repo.dir.path(), "ssh-keygen", &args);
    let list = list_of(&repo) + &repo.signer("carol");
    repo.write(SIGNERS, &list);
    let id = signed_id(&repo, || repo.sign("bob", Kind::Audit, &[SIGNERS]));
    repo.commit("add carol");
    assert_eq!(repo.cli(&["signer", "retire", "bob", "--yes"]).0, 0);

    let holds = format!("{id}  (its change of the signers holds)  audited {SIGNERS}");
    let take_back = "like a key that was added, edit the list.";
    let (code, said) = repo.cli(&["signer", "keep", "bob", "--all", "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("holds"), "{said}");
    let (code, said) = repo.cli(&["signer", "keep", "bob", "--in", "before", "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains(&holds) && said.contains(take_back), "{said}");
    let (code, said) = repo.cli(&["signer", "keep", "bob", &id, "--without", &id, "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("only what is marked here holds."), "{said}");
    let mut app = checkout(&repo);
    let said = screen_of(&mut app, 300, 60);
    assert!(said.contains(&holds), "{said}");
    press(&mut app, "Sjjc");
    assert_eq!(app.state(), Doing::Keep);
    let said = screen(&mut app);
    assert!(said.contains("(its change of the signers holds)"), "{said}");

    // As it says: the key that was added still signs.
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.sign("carol", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/three.rs", "a/two.rs"]);
}

/// Carol, whose kind of key ends sooner than that of alice, is on the list and audited `a/one.rs`. `None` when
/// her kind signs nothing any more, or cannot be made here.
fn short_lived() -> Option<Fixture> {
    let repo = Fixture::new("sha256");
    let is_over = key::Kind::of("ssh-ed25519").unwrap().last < today();
    if is_over || !make_carol(&repo, &["-t", "ed25519"]) {
        return None;
    }
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("carol")));
    repo.commit("carol");
    repo.sign_all("alice");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("carol", Kind::Audit, &["a/one.rs"]);
    repo.commit("audit");
    Some(repo)
}

#[test]
fn a_key_that_lasts_longer_vouches_for_what_others_signed() {
    let Some(repo) = short_lived() else {
        return;
    };
    let (code, said) = repo.cli(&["check"]);
    assert!(
        code == 0 && said.contains("  vouch    1 record is by a kind"),
        "{said}"
    );
    let (code, said) = repo.cli(&["signer", "vouch"]);
    assert_eq!(code, 0, "{said}");
    for part in ["can vouch for this record", "audited a/one.rs", "press `a`"] {
        assert!(said.contains(part), "{part}: {said}");
    }

    let mut app = checkout(&repo);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    let said = screen_of(&mut app, 200, 60);
    assert!(said.contains("audit again"), "{said}");
    assert!(said.contains("audited a/one.rs"), "{said}");
    press(&mut app, "a");
    // Her own key cannot, and signs nothing that would seem to.
    let before = repo.records().len();
    let said = app.sign(&repo.key("carol")).unwrap_err().to_string();
    assert!(said.contains("can vouch for nothing"), "{said}");
    assert_eq!(repo.records().len(), before);

    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    repo.commit("vouch");
    let (records, _) = record::load(&repo.repo()).unwrap();
    let [.., hers, vouch] = &records[..] else {
        panic!();
    };
    assert_eq!(vouch.body.vouched, std::slice::from_ref(&hers.digest));
    // Only this record needs a version of countersign that knows what it means.
    assert_eq!((hers.body.version, vouch.body.version), (2, 3));
    let (code, said) = repo.cli(&["signer", "vouch"]);
    assert!(code == 0 && said.contains("nothing to vouch for"), "{said}");
    let (code, said) = repo.cli(&["check"]);
    assert!(code == 0 && !said.contains("  vouch "), "{said}");
    assert!(said.contains("vouches for 1 earlier record"), "{said}");
    log(&repo, 0, &["the history is whole"]);
    let app = checkout(&repo);
    assert!(app.bodies().is_empty());
}

#[test]
fn a_mark_on_the_signers_is_about_what_it_vouches_for() {
    let Some(repo) = short_lived() else {
        return;
    };
    let mut app = checkout(&repo);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    press(&mut app, "a");
    assert_eq!(app.bodies().len(), 1);
    // One more record, which nobody has looked at here.
    repo.sign("carol", Kind::Audit, &["a/two.rs"]);
    let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
    let lost = format!("{SIGNERS} changed and lost");
    assert!(said.contains(&lost), "{said}");
}

#[test]
fn only_a_signature_of_the_signers_can_vouch() {
    let repo = Fixture::audited("sha256");
    let path = repo.root().join(RECORDS).join("vouch.toml");
    let digest = "0".repeat(64);
    let start = format!("repository = '{ID}'\nkind = 'audit'\ncreated = '2027-01-01T00:00:00Z'\n");
    let file = |path: &str| {
        format!("[[file]]\npath = '{path}'\nmode = '100644'\nblob = 'x'\nsha256 = 'x'\n")
    };
    for (version, about) in [(3, "a/one.rs"), (2, SIGNERS)] {
        let file = file(about);
        let text = format!("version = {version}\n{start}vouched = ['{digest}']\n{file}");
        repo.write_record("alice", &path, &text);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("can vouch for other records"), "{said}");
    }
}

#[test]
fn a_choice_needs_one_key_and_something_it_signed() {
    let repo = shared();
    let second = ["-q", "-t", "ed25519", "-N", "", "-f", "second"];
    run(repo.dir.path(), "ssh-keygen", &second);
    let keys = format!("['{}', '{}']", repo.public("bob"), repo.public("second"));
    let list = |kind: &str| format!("{}[signer.bob]\n{kind} = {keys}\n", repo.signer("alice"));
    repo.write(SIGNERS, &list("keys"));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("another key for bob");
    repo.write(SIGNERS, &list("retired"));
    assert_eq!(repo.report().retiring.len(), 2);
    let (code, said) = repo.cli(&["signer", "keep", "bob", "--all", "--yes"]);
    assert_eq!(code, 2, "{said}");
    assert!(
        said.contains(
            "bob has more than one key that is being retired. Name one by its fingerprint"
        ),
        "{said}"
    );
    let bob = repo.fingerprint("bob");
    assert_eq!(repo.cli(&["signer", "keep", &bob, "--all", "--yes"]).0, 0);

    let mut app = checkout(&repo);
    for (keys, why) in [
        ("Sjjc", "has more than one key that is being retired"),
        ("jc", "signed nothing that counts"),
    ] {
        press(&mut app, keys);
        assert_eq!(app.state(), Doing::Signers);
        let said = screen_at(&mut app, 200);
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn the_tui_chooses_which_records_of_a_retired_key_stay() {
    let (repo, [_, _, three]) = stolen();
    let mut app = checkout(&repo);
    let counting = |app: &mut App, count: usize| {
        let said = screen(app);
        let title = format!("{count} of 3 records of bob still count");
        assert!(said.contains(&title), "{said}");
    };
    press(&mut app, "S");
    assert!(screen(&mut app).contains("c what counts"));
    // Only a key that is being retired has a choice.
    press(&mut app, "c");
    assert_eq!(app.state(), Doing::Signers);
    assert!(screen_at(&mut app, 200).contains("no key that is being retired"));
    press(&mut app, "jjc");
    assert_eq!(app.state(), Doing::Keep);
    counting(&mut app, 3);
    press(&mut app, "a");
    counting(&mut app, 0);
    press(&mut app, "j ");
    counting(&mut app, 1);
    click(&mut app, &three);
    counting(&mut app, 2);

    press(&mut app, "cnowhere\n");
    assert_eq!(app.state(), Doing::Ask);
    assert!(screen(&mut app).contains("Commit? nowhere"));
    for _ in 0.."nowhere".len() {
        app.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    }
    press(&mut app, "before\n");
    counting(&mut app, 1);
    assert!(screen(&mut app).contains("1 of these 3 records are in before."));
    assert_eq!(repo.report().frozen[0].records.len(), 3);
    assert_eq!(press(&mut app, "\n"), Flow::Undone);
    assert!(screen_at(&mut app, 200).contains("1 of 3 records of bob still count once"));
    assert_eq!(repo.report().frozen[0].records.len(), 1);

    // It can be undone, and done again.
    update(&repo, &mut app);
    assert!(step(&mut app, 'z').contains("Undid: choose which records of bob still count."));
    assert_eq!(repo.report().frozen[0].records.len(), 3);
    update(&repo, &mut app);
    assert!(step(&mut app, 'y').contains("Redid: choose which records of bob"));
    update(&repo, &mut app);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    // What it says changed while it was on the screen, so the first one only says that.
    press(&mut app, "aa");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    assert_eq!(repo.waiting(), ["a/three.rs", "a/two.rs"]);
    // Once it is signed there is nothing to take back.
    let mut fresh = checkout(&repo);
    fresh.after_signing(app, 1);
    let said = screen_at(&mut fresh, 200);
    assert!(said.contains("Signed 1 file."), "{said}");
    assert!(!said.contains("cannot be undone"), "{said}");
}

#[test]
fn a_choice_that_no_longer_fits_is_no_step_any_more() {
    let (repo, [one, ..]) = stolen();
    let bob = repo.fingerprint("bob");
    let lost =
        format!("These steps cannot be undone or redone any more: the choice of records by {bob}.");
    let none_chosen = || {
        assert_eq!(repo.cli(&["signer", "retire", "bob", "--yes"]).0, 0);
        let mut app = checkout(&repo);
        press(&mut app, "Sjjca");
        assert_eq!(press(&mut app, "\n"), Flow::Undone);
        update(&repo, &mut app);
        assert!(repo.report().frozen[0].records.is_empty());
        app
    };
    let choose_one = || {
        assert_eq!(repo.cli(&["signer", "keep", "bob", &one, "--yes"]).0, 0);
    };
    let put_back = || repo.git(&["checkout", "--", SIGNERS]);
    put_back();

    // Somebody chose others, seen when everything is read again.
    let mut app = none_chosen();
    choose_one();
    update(&repo, &mut app);
    let said = screen_at(&mut app, 240);
    assert!(said.contains(&lost), "{said}");
    assert!(step(&mut app, 'z').contains("nothing to undo"));
    put_back();

    // The same, seen only in the moment of undoing.
    let mut app = none_chosen();
    choose_one();
    ctrl(&mut app, 'z');
    let said = screen_at(&mut app, 240);
    assert!(
        said.contains(&format!("Nothing was changed. {lost}")),
        "{said}"
    );
    assert_eq!(repo.report().frozen[0].records.len(), 1);
    put_back();

    // The key is no longer being retired.
    let mut app = none_chosen();
    put_back();
    update(&repo, &mut app);
    let said = screen_at(&mut app, 240);
    assert!(said.contains(&lost), "{said}");

    // Nor is it when the choice would be made again.
    let mut app = none_chosen();
    assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
    put_back();
    update(&repo, &mut app);
    ctrl(&mut app, 'y');
    let said = screen_at(&mut app, 240);
    assert!(
        said.contains(&format!("Nothing was changed. {lost}")),
        "{said}"
    );
    assert!(repo.report().retiring.is_empty());
}

#[test]
fn a_choice_made_elsewhere_closes_what_is_open_and_drops_the_mark() {
    let (repo, [one, ..]) = stolen();
    let mut app = checkout(&repo);
    press(&mut app, "Sjjc");
    assert_eq!(app.state(), Doing::Keep);
    let before = countersign_core::watch::look(&repo.repo(), "HEAD");
    assert_eq!(repo.cli(&["signer", "keep", "bob", &one, "--yes"]).0, 0);
    assert_ne!(countersign_core::watch::look(&repo.repo(), "HEAD"), before);
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Closed);
    let said = screen(&mut app);
    assert!(said.contains("still counts of a retired key"), "{said}");

    // A new record changes the list to choose from, and not what was chosen.
    let mut app = checkout(&repo);
    press(&mut app, "Sjjc");
    repo.sign("bob", Kind::Waive, &["a/Cargo.toml"]);
    repo.write("a/two.rs", "fn two() { 3 }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/two.rs"]);
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Closed);
    assert!(screen(&mut app).contains("What a key of bob signed changed"));

    let mut app = checkout(&repo);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    press(&mut app, "a");
    assert_eq!(app.bodies().len(), 1);
    assert_eq!(repo.cli(&["signer", "keep", "bob", "--all", "--yes"]).0, 0);
    let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
    assert!(said.contains("Nothing was signed"), "{said}");
}

#[test]
fn what_is_signed_along_with_the_retirement_of_its_key_counts() {
    let repo = shared();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let alice = repo.fingerprint("alice");
    assert_eq!(repo.cli(&["signer", "retire", &alice, "--yes"]).0, 0);
    assert_eq!(repo.waiting(), [SIGNERS, "a/one.rs", "a/two.rs"]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    // All but the last, which is waived.
    press(&mut app, "anan");
    press(&mut app, "wlater\n");
    assert_eq!(app.bodies().len(), 2);
    let before = repo.records().len();
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 3);
    assert_eq!(repo.records().len(), before + 6);
    assert_eq!(repo.waiting(), [""; 0]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("waived") && !said.contains("refused"),
        "{said}"
    );

    // Now the key is retired, and signs nothing more.
    repo.write("a/one.rs", "fn one() { 2 }\n");
    repo.commit("edit");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    assert!(repo.cli(&["check"]).1.contains("refused"));
}

#[test]
fn squashing_two_changes_of_the_signers_changes_nothing() {
    both(|repo| {
        repo.sign_all("alice");
        repo.commit("audit");
        repo.git(&["checkout", "-q", "-b", "lane"]);
        let [alice, bob] = ["alice", "bob"].map(|name| repo.signer(name));
        for (list, message) in [(format!("{alice}{bob}"), "add"), (bob, "drop")] {
            repo.write(SIGNERS, &list);
            repo.sign("alice", Kind::Audit, &[SIGNERS]);
            repo.commit(message);
        }
        repo.sign_all("bob");
        repo.commit("audit again");
        repo.git(&["checkout", "-q", "master"]);
        repo.git(&["merge", "-q", "--squash", "lane"]);
        repo.commit("squashed");

        // A clone of the main branch has no commit with the list in between.
        let from = format!("file://{}", repo.root().display());
        let args = [
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "master",
            &from,
            "fresh",
        ];
        run(repo.dir.path(), "git", &args);
        let fresh = repo.dir.path().join("fresh");
        repo.trust();
        let out = repo.program(&fresh).arg("check").output().unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(0), "{said}");
    });
}

#[test]
fn a_key_that_may_not_work_is_pointed_out() {
    let repo = Fixture::audited("sha256");
    let (alice, bob) = (repo.fingerprint("alice"), repo.fingerprint("bob"));
    let (code, said) = repo.cli(&["signer", "add", "bob", &bob, "--yes"]);
    assert_eq!(code, 2, "{said}");
    assert!(
        said.contains("a fingerprint does not say which key"),
        "{said}"
    );
    let bob = repo.public("bob");
    for key in [&bob[..bob.len() - 1], &format!("{bob}=")] {
        let (code, said) = repo.cli(&["signer", "add", "bob", key, "--yes"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("is not a whole public key"), "{said}");
    }
    let (code, said) = repo.cli(&[
        "signer",
        "add",
        "bob",
        &format!("{bob} bob@laptop"),
        "--yes",
    ]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("laptop"), "{said}");
    let warns = |said: &str| said.contains("No key that could still change this list ever signed");
    assert!(!warns(&said), "{said}");

    // Bob never signed, so nobody knows whether he can.
    let (code, said) = asked(&repo, ".", "signer", &["retire", &alice], "n\n");
    assert_eq!(code, 1, "{said}");
    assert!(warns(&said), "{said}");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("add bob");
    repo.sign("bob", Kind::Audit, &["a/Cargo.toml"]);
    let (code, said) = repo.cli(&["signer", "retire", &alice, "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(!warns(&said), "{said}");
    repo.sign("bob", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.cli(&["check"]).0, 0);
}

/// Bob may sign until this many days from now, says alice.
fn bob_until(days: i64) -> Fixture {
    let repo = shared();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    let last = (Timestamp::now() + SignedDuration::from_hours(24 * days)).strftime("%Y-%m-%d");
    let (code, said) = repo.cli(&["signer", "until", "bob", &last.to_string(), "--yes"]);
    assert_eq!(code, 0, "{said}");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("bob until");
    repo
}

#[test]
fn a_key_that_is_over_blocks_until_it_is_retired() {
    check_shows(&bob_until(3), 0, "  ending   SHA256:");
    assert!(!bob_until(30).cli(&["check"]).1.contains("ending"));
    assert_eq!(bob_until(0).cli(&["check"]).0, 0);

    let repo = bob_until(-1);
    // No file changes state: what bob signed today is from after his last day, though.
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    check_shows(&repo, 1, "  problem  the last day of SHA256:");
    check_shows(&repo, 1, "made after the last day of SHA256:");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(screen_at(&mut app, 200).contains("Retire it, or give it a later day"));
    press(&mut app, "a");
    let bob = repo.fingerprint("bob");
    let said = app.may_sign(&bob, &app.bodies()).unwrap_err().to_string();
    assert!(said.contains("Now it only withdraws"), "{said}");

    // An earlier date is taken at its word, but the key still blocks.
    repo.sign_as("bob", hours_ago(72));
    assert_eq!(repo.waiting(), [""; 0]);
    check_shows(&repo, 1, "  problem  the last day of SHA256:");
    assert_eq!(repo.cli(&["signer", "retire", "bob", "--yes"]).0, 0);
    assert!(!list_of(&repo).contains("until"));
    // Whoever retires it sees that record, and not the one from after the last day.
    let said = screen_at(&mut App::new(repo.repo(), repo.report(), "HEAD"), 200);
    assert!(said.contains("Its last day is"), "{said}");
    let frozen = repo.report().frozen;
    assert_eq!(frozen[0].records.len(), 1);
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_last_day_is_given_in_every_way_there_is() {
    let repo = Fixture::new("sha256");
    fs::remove_file(repo.root().join(SIGNERS)).unwrap();
    let (key, bob) = (repo.key("alice"), repo.key("bob"));
    let (key, bob) = (key.to_str().unwrap(), bob.to_str().unwrap());
    let init = [
        "init",
        "--key",
        key,
        "--user",
        "alice",
        "--until",
        "2032-01-31",
    ];
    assert_eq!(repo.cli(&init).0, 0);
    let add = [
        "signer",
        "add",
        "bob",
        bob,
        "--until",
        "2032-02-28",
        "--yes",
    ];
    assert_eq!(repo.cli(&add).0, 0);
    let said = repo.cli(&["signer"]).1;
    for day in ["2032-01-31", "2032-02-28"] {
        assert!(said.contains(&format!("  until {day}")), "{said}");
    }
    assert_eq!(repo.cli(&["signer", "until", "bob", "never", "--yes"]).0, 0);
    assert!(!repo.cli(&["signer"]).1.contains("2032-02-28"));
    assert_eq!(repo.cli(&["signer", "until", "bob", "soon", "--yes"]).0, 2);

    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "Sjuno\n");
    assert!(screen(&mut app).contains("type a day like 2027-03-31"));
    for _ in 0..2 {
        app.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    }
    press(&mut app, "2031-12-31\n");
    assert!(screen_at(&mut app, 200).contains("sign until 2031-12-31"));
    assert_eq!(press(&mut app, "y"), Flow::Configured(SIGNERS));
    assert!(list_of(&repo).contains("= 2031-12-31 }"));
}

#[test]
fn a_retired_key_without_a_word_about_its_records_has_none() {
    let repo = retired();
    let report = repo.report();
    let file = report.files.iter().find(|f| f.entry.path == SIGNERS);
    let mut body = report.body(Kind::Audit, None, &[file.unwrap()]);
    assert_eq!(body.frozen.len(), 1);
    body.frozen.clear();
    record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    assert_eq!(repo.waiting(), ["a/one.rs"]);

    // Only an audit of the list can say it.
    let path = repo.root().join(RECORDS).join("odd.toml");
    let text = "version = 2\nrepository = 'x'\nkind = 'audit'\ncreated = '2026-01-01T00:00:00Z'\n\
                [[frozen]]\nkey = 'SHA256:x'\nrecords = []\n";
    repo.write_record("alice", &path, text);
    check_shows(&repo, 1, "problem  record odd: only an audit of");
}

#[test]
fn a_signature_made_for_something_else_does_not_count() {
    let repo = Fixture::new("sha256");
    repo.sign_all("alice");
    for path in repo.records() {
        if path.extension().unwrap() == "sig" {
            fs::remove_file(path).unwrap();
        }
    }
    let record = repo.records().remove(0);
    let key = repo.key("alice");
    let args = [
        "-q",
        "-Y",
        "sign",
        "-n",
        "file",
        "-f",
        key.to_str().unwrap(),
    ];
    run(
        &repo.root(),
        "ssh-keygen",
        &[&args[..], &[record.to_str().unwrap()]].concat(),
    );
    assert!(repo.report().blocked());
}

#[test]
fn a_signer_cannot_add_itself() {
    let repo = Fixture::audited("sha256");
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.commit("add bob");
    repo.sign("bob", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), [SIGNERS]);

    // Until alice agrees, nothing bob signs counts either.
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [SIGNERS, "a/one.rs"]);

    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn handing_over_to_another_signer_keeps_the_handover_valid() {
    let repo = Fixture::audited("sha256");
    repo.write(SIGNERS, &repo.signer("bob"));
    repo.commit("hand over");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("approve");
    // Alice's audits went with her key; her last approval of the list did not.
    assert_eq!(repo.waiting(), [CONFIG, "a/one.rs", "a/two.rs"]);
    repo.sign_all("bob");
    assert_eq!(repo.waiting(), [""; 0]);

    repo.write(SIGNERS, &repo.signer("alice"));
    repo.commit("bring the removed key back");
    assert!(repo.waiting().contains(&SIGNERS.to_owned()));
}

#[test]
fn a_second_first_signature_is_an_error() {
    let repo = Fixture::audited("sha256");
    repo.write(SIGNERS, &repo.signer("bob"));
    repo.commit("take over");
    let mut report = repo.report();
    report.signers_base = None;
    let file = report
        .files
        .iter()
        .find(|file| file.entry.path == SIGNERS)
        .unwrap();
    let body = report.body(Kind::Audit, None, &[file]);
    record::sign(&repo.repo(), &repo.key("bob"), &body, |_| true).unwrap();
    assert!(repo.try_report().is_err());
    assert_eq!(repo.cli(&["check"]).0, 2);
}

/// Sign that the signers go from the blob `base` to `to`, dated `created`.
fn sign_signers(repo: &Fixture, key: &str, base: &str, to: &str, created: Timestamp) {
    repo.write(SIGNERS, to);
    let entry = repo.repo().worktree_entry(SIGNERS).unwrap().unwrap();
    // The list itself must be in the clone.
    repo.git(&["hash-object", "-w", SIGNERS]);
    let pin = Pin {
        path: entry.path,
        mode: entry.mode,
        blob: entry.blob,
        sha256: entry.sha256,
        base: Some(base.to_owned()),
        base_sha256: None,
    };
    let mut body = Body::new(ID, Kind::Audit, None, vec![pin], Vec::new());
    body.created = created;
    record::sign(&repo.repo(), &repo.key(key), &body, |_| true).unwrap();
}

fn hours_ago(hours: i64) -> Timestamp {
    Timestamp::now() - SignedDuration::from_hours(hours)
}

/// Alice and bob may sign, and the blob that says so. Then only alice may, says alice, two hours ago.
fn bob_dropped() -> (Fixture, String) {
    let repo = Fixture::new("sha256");
    let both = repo.signer("alice") + &repo.signer("bob");
    repo.write(SIGNERS, &both);
    repo.commit("both");
    let created = hours_ago(9);
    let report = repo.report();
    let files: Vec<_> = report.files.iter().filter(|f| f.blocks()).collect();
    let mut body = report.body(Kind::Audit, None, &files);
    body.created = created;
    record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    repo.commit("audit");
    let blob = blob_of(&repo, SIGNERS);
    sign_signers(&repo, "alice", &blob, &repo.signer("alice"), hours_ago(2));
    repo.commit("drop bob");
    assert_eq!(repo.cli(&["check"]).0, 0);
    (repo, blob)
}

#[test]
fn a_dropped_key_cannot_come_back_with_an_earlier_date() {
    let (repo, both) = bob_dropped();
    let mine = repo.signer("alice") + &repo.signer("bob") + "# bob again\n";
    sign_signers(&repo, "bob", &both, &mine, hours_ago(5));
    repo.commit("backdate");
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert_eq!(repo.waiting(), [SIGNERS, "a/one.rs"]);
    // The list alice left stands, as if bob had not tried.
    repo.write(SIGNERS, &repo.signer("alice"));
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn a_dropped_key_cannot_come_back_from_before_other_changes() {
    let (repo, both) = {
        let repo = Fixture::new("sha256");
        let both = repo.signer("alice") + &repo.signer("bob");
        repo.write(SIGNERS, &both);
        repo.sign_all("alice");
        repo.commit("audit");
        let blob = blob_of(&repo, SIGNERS);
        (repo, blob)
    };
    // Bob is dropped only by the second change, which does not start from the list he starts from.
    let later = |hours| Timestamp::now() + SignedDuration::from_hours(hours);
    let noted = repo.signer("alice") + &repo.signer("bob") + "# noted\n";
    sign_signers(&repo, "alice", &both, &noted, later(5));
    let noted = repo.repo().worktree_entry(SIGNERS).unwrap().unwrap().blob;
    sign_signers(&repo, "alice", &noted, &repo.signer("alice"), later(6));
    assert_eq!(repo.waiting(), [""; 0]);
    let mine = repo.signer("alice") + &repo.signer("bob") + "# bob again\n";
    sign_signers(&repo, "bob", &both, &mine, later(1));
    assert_eq!(repo.waiting(), [SIGNERS]);
}

#[test]
fn two_changes_that_drop_each_others_key_are_an_error() {
    let (repo, both) = bob_dropped();
    let good = repo.records();
    for created in [hours_ago(5), hours_ago(1)] {
        sign_signers(&repo, "bob", &both, &repo.signer("bob"), created);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("remove the one you did not make"), "{said}");
        for path in repo.records() {
            if !good.contains(&path) {
                fs::remove_file(path).unwrap();
            }
        }
        repo.write(SIGNERS, &repo.signer("alice"));
        assert_eq!(repo.cli(&["check"]).0, 0);
    }
}

#[test]
fn changes_that_drop_each_others_keys_never_bring_back_the_list_before_them() {
    let repo = Fixture::new("sha256");
    let args = [
        "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "carol", "-f", "carol",
    ];
    run(repo.dir.path(), "ssh-keygen", &args);
    let all = ["alice", "bob", "carol"].map(|key| repo.signer(key));
    let [alice, bob, carol] = &all;
    repo.write(SIGNERS, &all.concat());
    repo.sign_all("alice");
    repo.commit("audit");
    let before = blob_of(&repo, SIGNERS);
    let later = |hours| Timestamp::now() + SignedDuration::from_hours(hours);
    // Carol changes the list, and then alice drops bob.
    let noted = all.concat() + "# noted\n";
    sign_signers(&repo, "carol", &before, &noted, later(3));
    let base = repo.repo().worktree_entry(SIGNERS).unwrap().unwrap().blob;
    let dropped = format!("{alice}{carol}");
    sign_signers(&repo, "alice", &base, &dropped, later(4));
    assert_eq!(repo.cli(&["check"]).0, 0);
    let good = repo.records();
    // Bob drops carol from the list before both.
    for hours in [2, 5] {
        let mine = format!("{alice}{bob}");
        sign_signers(&repo, "bob", &before, &mine, later(hours));
        repo.write(SIGNERS, &all.concat());
        repo.write("a/one.rs", "fn one() { evil() }\n");
        repo.commit("edit");
        let entry = |entry: &countersign_core::git::Entry| entry.path == "a/one.rs";
        let entry = repo.repo().entries("HEAD").unwrap().into_iter().find(entry);
        let entry = entry.unwrap();
        let pin = Pin {
            path: entry.path,
            mode: entry.mode,
            blob: entry.blob,
            sha256: Some(countersign_core::git::sha256(b"fn one() { evil() }\n")),
            base: None,
            base_sha256: None,
        };
        let body = Body::new(ID, Kind::Audit, None, vec![pin], Vec::new());
        record::sign(&repo.repo(), &repo.key("bob"), &body, |_| true).unwrap();
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("remove the one you did not make"), "{said}");
        log(&repo, 2, &["cannot tell who may sign"]);
        for path in repo.records() {
            if !good.contains(&path) {
                fs::remove_file(path).unwrap();
            }
        }
        repo.write(SIGNERS, &dropped);
        assert_eq!(repo.waiting(), ["a/one.rs"]);
    }
}

#[test]
fn signers_added_apart_keep_the_earlier_change() {
    let repo = shared();
    repo.commit("audit");
    let both = blob_of(&repo, SIGNERS);
    let later = |hours| Timestamp::now() + SignedDuration::from_hours(hours);
    let one = repo.signer("alice") + &repo.signer("bob") + "# one\n";
    let two = repo.signer("alice") + &repo.signer("bob") + "# two\n";
    sign_signers(&repo, "bob", &both, &two, later(2));
    sign_signers(&repo, "alice", &both, &one, later(1));
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write(SIGNERS, &two);
    assert_eq!(repo.waiting(), [SIGNERS]);
}

#[test]
fn a_list_of_signers_that_is_back_can_change_again() {
    let repo = Fixture::audited("sha256");
    let (alice, bob) = (repo.signer("alice"), repo.signer("bob"));
    let later = |hours| Timestamp::now() + SignedDuration::from_hours(hours);
    let blob = || repo.repo().worktree_entry(SIGNERS).unwrap().unwrap().blob;
    let first = blob();
    sign_signers(&repo, "alice", &first, &bob, later(1));
    sign_signers(&repo, "bob", &blob(), &alice, later(2));
    assert_eq!(blob(), first);
    sign_signers(&repo, "alice", &first, &format!("{bob}# again\n"), later(3));
    assert!(!repo.waiting().contains(&SIGNERS.to_owned()));
}

#[test]
fn opening_a_folder_needs_a_signature_even_when_that_restores_an_old_config() {
    let repo = Fixture::audited("sha256");
    repo.write(CONFIG, &FILES.replace("'open'", "'locked'"));
    repo.commit("grow");
    assert_eq!(repo.waiting(), [CONFIG, "b/other.rs"]);
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write(CONFIG, FILES);
    repo.commit("shrink back");
    assert_eq!(repo.waiting(), [CONFIG]);
}

#[test]
fn dropping_a_key_does_not_bring_back_the_config_before_its_own() {
    for seen in [Kind::Audit, Kind::Waive] {
        let repo = shared();
        repo.write(CONFIG, &FILES.replace("'open'", "'locked'"));
        repo.commit("grow");
        repo.sign("bob", seen, &[CONFIG, "b/other.rs"]);
        assert_eq!(repo.waiting(), [""; 0]);
        repo.write(CONFIG, FILES);
        repo.commit("shrink back");
        assert_eq!(repo.waiting(), [CONFIG]);

        drop_bob(&repo);
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains(&format!("changed  {CONFIG}")), "{said}");
        // It is what alice audited once, so there is no diff: the whole file has to be read.
        let shown = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        assert!(shown.contains("'a/' = 'locked'"), "{shown}");
        assert!(!shown.contains("Same content"), "{shown}");

        // What bob signs can end an approval, but never be one.
        repo.sign("bob", Kind::Audit, &[CONFIG]);
        assert_eq!(repo.waiting(), [CONFIG]);
        repo.sign("alice", Kind::Audit, &[CONFIG]);
        assert_eq!(repo.cli(&["check"]).0, 0);
    }
}

#[test]
fn a_dropped_key_that_signed_the_same_config_ends_nothing() {
    let repo = shared();
    repo.sign("bob", Kind::Audit, &[CONFIG]);
    drop_bob(&repo);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn an_entry_that_locks_nothing_blocks_and_others_are_listed() {
    let repo = Fixture::audited("sha256");
    repo.write(CONFIG, &format!("{FILES}'z/' = 'open'\n'B/' = 'locked'\n"));
    repo.sign_all("alice");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1);
    let problem = "problem  `B/` is to be locked, but covers no file";
    assert!(said.contains(problem), "{said}");
    assert!(said.contains("unused   `z/` in"), "{said}");
    repo.write(CONFIG, &format!("{FILES}'z/' = 'open'\n"));
    repo.sign_all("alice");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn what_no_entry_covers_blocks_until_somebody_decides() {
    let repo = Fixture::audited("sha256");
    repo.write("new/x/one.rs", "fn one() {}\n");
    repo.write("new/two.rs", "fn two() {}\n");
    repo.write("build.rs", "fn main() {}\n");
    repo.commit("sneak in");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("undecided  new/ (2 files)\n"), "{said}");
    assert!(said.contains("undecided  build.rs\n"), "{said}");
    assert!(said.contains("No entry covers 3 files."), "{said}");

    // Nobody can sign that away.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "n");
    let said = screen(&mut app);
    assert!(
        said.contains("? 3 undecided") && said.contains("? one.rs"),
        "{said}"
    );
    press(&mut app, "a");
    assert!(screen(&mut app).contains("Press t to lock or open it"));

    // Deciding does it, once that is signed.
    press(&mut app, "To");
    assert!(screen(&mut app).contains("+\"/\" = \"open\""));
    assert_eq!(press(&mut app, "y"), Flow::Configured(CONFIG));
    assert_eq!(repo.waiting(), [CONFIG]);
    repo.sign_all("alice");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_removed_file_that_no_entry_covers_still_needs_a_signature() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-rq", "a"]);
    repo.write(CONFIG, "version = 1\n[files]\n'b/' = 'open'\n");
    repo.commit("take it all out");
    assert_eq!(
        repo.waiting(),
        [CONFIG, "a/one.rs", "a/two.rs", "a/Cargo.toml"]
            .map(str::to_owned)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    repo.sign_all("alice");
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn why_names_the_entry_that_decides() {
    let repo = Fixture::new("sha256");
    repo.write(CONFIG, &format!("{FILES}[areas]\nnet = ['a/']\n"));
    let why = |path| repo.cli(&["why", path]);
    let said = "a/one.rs: locked by `a/`\narea: net\nmay sign: alice\n";
    assert_eq!(why("a/one.rs"), (0, said.to_owned()));
    let said = "c/new.rs: undecided: no entry covers it\n";
    assert_eq!(why("c/new.rs"), (0, said.to_owned()));
    assert_eq!(
        why(CONFIG),
        (0, format!("{CONFIG}: locked, always\nmay sign: alice\n"))
    );
    assert_eq!(why("a").0, 2);
}

#[test]
fn a_change_of_the_config_says_what_it_does() {
    let repo = Fixture::audited("sha256");
    repo.write(CONFIG, &FILES.replace("'a/' = 'locked'", "'a/' = 'open'"));
    let (code, said) = repo.cli(&["diff", CONFIG]);
    assert_eq!(code, 1);
    for part in ["2 files change tier:", "  a/one.rs  locked -> open"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen(&mut app);
    assert!(said.contains(">   a/two.rs  locked -> open"), "{said}");

    // The first config is an edit too.
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen(&mut app);
    assert!(said.contains("undecided -> locked"), "{said}");

    repo.sign_all("alice");
    repo.write(CONFIG, "base = 'origin/master'\n");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("it has no `version = 1`"), "{said}");
}

#[test]
fn missing_history_is_not_a_pass() {
    let repo = Fixture::audited("sha256");
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.commit("add bob");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    // Without the copies, only the first commits have the list before this one.
    fs::remove_dir_all(repo.root().join(LISTS)).unwrap();
    repo.commit("approve");
    assert_eq!(repo.cli(&["check"]).0, 0);
    let from = format!("file://{}", repo.root().display());
    run(
        repo.dir.path(),
        "git",
        &["clone", "-q", "--depth=1", &from, "shallow"],
    );
    let out = repo
        .program(&repo.dir.path().join("shallow"))
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("shallow"));
}

#[test]
fn notice_names_what_nobody_will_read() {
    let repo = Fixture::audited("sha256");
    repo.write("b/new/one.rs", "\n");
    repo.write("b/new/two.rs", "\n");
    repo.write("c/three.rs", "\n");
    repo.commit("add");
    let (code, said) = repo.cli(&["notice"]);
    assert_eq!(code, 0);
    for part in [
        "no entry of .countersign/config.toml covers what this commit adds:\n  c/ (1 file)",
        "nobody has to read it before a release:\n  b/new/ (2 files)",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("has audited"), "{said}");
}

#[test]
fn check_lists_what_came_to_open_folders_without_blocking() {
    let repo = Fixture::audited("sha256");
    repo.write("b/new/one.rs", "\n");
    repo.commit("add");
    let first = commit_of(&repo, "HEAD");
    repo.write("b/new/two.rs", "\n");
    repo.commit("add more");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("open     b/new/ (2 files)  (new since"),
        "{said}"
    );
    let (code, said) = repo.cli(&["check", "--since", &first]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("open     b/new/two.rs  (new since"), "{said}");
    assert_eq!(repo.cli(&["check", "--since", "nowhere"]).0, 2);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "E");
    let said = screen(&mut app);
    assert!(
        said.contains("+ two.rs") && said.contains("+ 2 new, open"),
        "{said}"
    );

    // Once the config was looked at again, they are not new.
    repo.write(CONFIG, &format!("{FILES}# seen\n"));
    repo.sign_all("alice");
    repo.commit("look at it again");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("new since"), "{said}");

    let from = format!("file://{}", repo.root().display());
    let args = ["clone", "-q", "--depth=1", &from, "shallow"];
    run(repo.dir.path(), "git", &args);
    let out = repo
        .program(&repo.dir.path().join("shallow"))
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("Cannot tell which files are new"), "{said}");
}

#[test]
fn going_back_to_an_older_audited_version_passes_but_is_reported() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    repo.sign_all("alice");
    assert!(!repo.cli(&["check"]).1.contains("older"));
    // Whoever did this had no key.
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("undo the fix");
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("older    a/one.rs  (audited "), "{said}");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    click(&mut app, "↶ one.rs");
    let said = screen(&mut app);
    assert!(said.contains("but another version was on"), "{said}");
}

#[test]
fn notice_speaks_only_when_audited_code_changes() {
    let repo = Fixture::new("sha256");
    repo.write("a/one.rs", "fn one() { 0 }\n");
    repo.commit("before any audit");
    assert_eq!(repo.cli(&["notice"]), (0, String::new()));
    repo.sign_all("alice");
    repo.commit("audit");
    assert_eq!(repo.cli(&["notice"]), (0, String::new()));

    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/three.rs", "\n");
    repo.write("b/other.rs", "\n");
    repo.commit("edit");
    let (code, said) = repo.cli(&["notice"]);
    assert_eq!(code, 0);
    assert!(
        said.contains("a/one.rs") && said.contains("a/three.rs"),
        "{said}"
    );
    assert!(!said.contains("b/other.rs"), "{said}");

    repo.write("b/other.rs", "// again\n");
    repo.commit("unrelated");
    assert_eq!(repo.cli(&["notice"]), (0, String::new()));

    repo.git(&["rm", "-q", "a/two.rs"]);
    repo.commit("delete");
    let said = repo.cli(&["notice"]).1;
    assert!(
        said.contains("a/two.rs") && !said.contains("a/one.rs"),
        "{said}"
    );
    repo.write("b/other.rs", "// and again\n");
    repo.commit("unrelated");
    assert_eq!(repo.cli(&["notice"]), (0, String::new()));
}

#[test]
fn check_and_notice_spell_out_what_a_terminal_would_hide_in_a_path() {
    let paths = ["a/evil\r  ready    fine\u{1b}[2K.rs", "a/one\u{200b}.rs"];
    let shown = [
        "a/evil⟨U+000D⟩  ready    fine⟨U+001B⟩[2K.rs",
        "a/one⟨U+200B⟩.rs",
    ];
    both(|repo| {
        let says = |command, code, rows: [String; 2]| {
            let (exit, said) = repo.cli(&[command]);
            assert_eq!(exit, code, "{said}");
            for row in rows {
                assert!(said.lines().any(|line| line.starts_with(&row)), "{said}");
            }
            assert!(!said.contains(['\r', '\u{1b}', '\u{200b}']), "{said}");
        };
        let rows = |label: &str| shown.map(|path| format!("  {label}{path}"));
        repo.sign_all("alice");
        for path in paths {
            repo.write(path, "fn hidden() {}\n");
        }
        repo.commit("add");
        says("check", 1, rows("new      "));
        says("notice", 0, rows(""));

        repo.sign("alice", Kind::Waive, &paths);
        says("check", 0, rows("waived   "));
        // What is signed, and compared, is the path as it is.
        let report = repo.report();
        let waived = report.files.iter();
        let waived = waived.filter(|file| matches!(file.state, State::Waived { .. }));
        let waived: Vec<&str> = waived.map(|file| file.entry.path.as_str()).collect();
        assert_eq!(waived, paths);

        repo.sign("alice", Kind::Audit, &paths);
        assert_eq!(repo.waiting(), [""; 0]);
        repo.sign("alice", Kind::Withdraw, &paths);
        says("check", 1, rows("withdrawn  "));
        repo.sign("alice", Kind::Audit, &paths);
        for path in paths {
            repo.write(path, "fn edited() {}\n");
        }
        repo.commit("edit");
        says("check", 1, rows("changed  "));
        says("notice", 0, rows(""));
        for path in paths {
            fs::remove_file(repo.root().join(path)).unwrap();
        }
        repo.commit("delete");
        says("check", 1, rows("removed  "));
    });
}

#[test]
fn a_missing_blob_is_named_with_its_path_spelled_out() {
    both(|repo| {
        let path = "a/evil\r\u{1b}[2K.rs";
        repo.write(path, "fn hidden() {}\n");
        repo.commit("add");
        let blob = blob_of(repo, path);
        let (folder, name) = blob.split_at(2);
        let object = repo.root().join(".git/objects").join(folder).join(name);
        fs::remove_file(object).unwrap();
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 2, "{said}");
        let error = format!("blob {blob} of a/evil⟨U+000D⟩⟨U+001B⟩[2K.rs is not in this clone");
        assert!(said.contains(&error), "{said}");
    });
}

#[test]
fn a_record_is_named_with_its_file_name_spelled_out() {
    both(|repo| {
        repo.sign_all("alice");
        let is_toml = |path: &PathBuf| path.extension().is_some_and(|ext| ext == "toml");
        let signed = fs::read_to_string(repo.records().into_iter().find(is_toml).unwrap()).unwrap();

        let path = repo.root().join(RECORDS).join("x\r  ready\u{1b}[2K.toml");
        let shown = "record x⟨U+000D⟩  ready⟨U+001B⟩[2K";
        let says = |code, row: String| {
            let (exit, said) = repo.cli(&["check"]);
            assert_eq!(exit, code, "{said}");
            assert!(said.lines().any(|line| line.starts_with(&row)), "{said}");
            assert!(!said.contains(['\r', '\u{1b}']), "{said}");
        };
        fs::write(&path, "").unwrap();
        says(1, format!("  problem  {shown}: missing or invalid"));
        repo.write_record("alice", &path, "kind = 'audit'\n");
        says(1, format!("  problem  {shown}: "));
        repo.write_record("alice", &path, "version = 4\n");
        says(2, format!("countersign: {shown} is format 4"));
        repo.write_record("bob", &path, &signed);
        says(0, format!("  refused  {shown}: SHA256:"));
        repo.write_record("alice", &path, &without_sha256(&signed));
        says(1, format!("  refused  {shown}: does not cover"));
    });
}

/// What nobody should be able to send to a terminal, and how it is shown.
const HIDDEN: &str = "x\r\n  ready\u{1b}[2K\u{202e}";
const SHOWN: &str = "x␍⟨U+000A⟩  ready⟨U+001B⟩[2K⟨U+202E⟩";

/// Run `check`, which must exit with `code` and print `text`, with nothing hidden.
fn check_shows(repo: &Fixture, code: i32, text: &str) {
    let (exit, said) = repo.cli(&["check"]);
    assert_eq!(exit, code, "{said}");
    assert!(said.lines().any(|line| line.contains(text)), "{said}");
    assert!(!said.contains(['\r', '\u{1b}', '\u{202e}']), "{said}");
    assert!(!said.contains("\n  ready"), "{said}");
}

#[test]
fn a_reason_and_a_signer_are_spelled_out() {
    let name = "ali\rce\u{1b}[2K\u{202e}";
    let by = "ali⟨U+000D⟩ce⟨U+001B⟩[2K⟨U+202E⟩";
    let repo = Fixture::new("sha256");
    let table = r#""ali\rce\u001b[2K\u202e""#;
    repo.write(SIGNERS, &repo.signer("alice").replace("alice", table));
    repo.sign_all("alice");
    let sign = |kind| {
        let report = repo.report();
        let is_ours = |path: &str| ["a/one.rs", "a/Cargo.toml"].contains(&path);
        let files = report.files.iter();
        let files: Vec<_> = files.filter(|file| is_ours(&file.entry.path)).collect();
        let body = report.body(kind, Some(HIDDEN.to_owned()), &files);
        record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    };
    let shows = |code, before: &str| {
        let (_, said) = repo.cli(&["check"]);
        let row = said.lines().find(|line| line.starts_with(before));
        let row = row.unwrap_or_else(|| panic!("{said}"));
        assert!(row.contains(by), "{said}");
        check_shows(&repo, code, &format!(": {SHOWN})"));
    };

    sign(Kind::Withdraw);
    shows(1, "  withdrawn  a/one.rs  (ali");
    shows(1, "  warning  a/Cargo.toml  (withdrawn; ali");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    sign(Kind::Waive);
    shows(0, "  waived   a/one.rs  (ali");
    // What was signed is the text as it is.
    let report = repo.report();
    let mut files = report.files.iter();
    let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
    let State::Waived { by, reason, .. } = &file.state else {
        panic!("{:?}", file.state);
    };
    assert_eq!((by.as_str(), reason.as_str()), (name, HIDDEN));

    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    sign(Kind::Waive);
    shows(0, "  waived   a/one.rs  (removed; ali");
}

#[test]
fn an_entry_is_named_with_its_key_spelled_out() {
    let repo = Fixture::new("sha256");
    let name = r#""x\r\n  ready\u001b[2K\u202e""#;
    repo.write(CONFIG, &format!("{FILES}{name} = 'locked'\n"));
    let row = format!("  problem  `{SHOWN}` is to be locked, but covers no file");
    check_shows(&repo, 1, &row);
}

#[test]
fn an_error_spells_out_what_it_quotes() {
    let hidden = r#""x\r\n  ready\u001b[2K\u202e""#;
    let repo = Fixture::audited("sha256");
    let path = repo.root().join(RECORDS).join("odd.toml");
    repo.write_record("alice", &path, &format!("version = 1\n{hidden} = 1\n"));
    let place = "TOML parse error at line 2, column 1";
    let row = format!("  problem  record odd: {place}: unknown field `{SHOWN}`");
    check_shows(&repo, 1, &row);
    // A comment may hold a character as it is, on the line the parser would show.
    repo.write_record("alice", &path, "version = 'x' # \u{202e}\n");
    check_shows(
        &repo,
        1,
        "  problem  record odd: TOML parse error at line 1",
    );

    // As the first list of signers, whose content must be read.
    let (sha256, created) = ("0".repeat(64), "2026-01-01T00:00:00Z");
    let head = format!(
        "version = 2\nrepository = '{ID}'\nkind = 'audit'\ncreated = '{created}'\n[[file]]\n"
    );
    let pin = format!("path = '{SIGNERS}'\nmode = '100644'\nsha256 = '{sha256}'\n");
    repo.write_record("alice", &path, &format!("{head}{pin}blob = {hidden}\n"));
    let error = format!("countersign: blob {SHOWN} is not in this clone");
    check_shows(&repo, 2, &error);
    fs::remove_file(&path).unwrap();

    repo.write(CONFIG, &format!("version = 1\n{hidden} = 1\n"));
    let error = format!("invalid {CONFIG}: TOML parse error at line 2, column 1: unknown field");
    check_shows(&repo, 2, &format!("{error} `{SHOWN}`"));
    repo.write(CONFIG, &format!("version = 1\n[files]\n'**/a*'={hidden}\n"));
    check_shows(&repo, 2, &format!("unknown variant `{SHOWN}`"));
    let key = hidden.replace("ready", "/**/a/");
    repo.write(CONFIG, &format!("version = 1\n[files]\n{key} = 'open'\n"));
    let error = format!("invalid {CONFIG}: `{}`", SHOWN.replace("ready", "/**/a/"));
    check_shows(&repo, 2, &error);

    let repo = Fixture::new("sha256");
    let key = r#""x\u001b[2K\u202e AAAA""#;
    repo.write(SIGNERS, &format!("[signer.a]\nkeys = [{key}]\n"));
    check_shows(&repo, 2, "of the kind `x⟨U+001B⟩[2K⟨U+202E⟩`");
}

#[test]
fn what_git_says_is_spelled_out_but_keeps_its_line_breaks() {
    let repo = Fixture::new("sha256");
    // Git repeats both characters in the name as they are.
    let args = ["cat-file", "blob", "HEAD:x\u{202e}\ny"];
    let said = repo.repo().run(&args).unwrap_err().to_string();
    assert!(said.starts_with("git cat-file: "), "{said}");
    assert!(said.contains("x⟨U+202E⟩\ny"), "{said}");
}

#[test]
fn init_lists_the_key_and_keeps_an_existing_config() {
    let repo = Fixture::new("sha256");
    fs::remove_file(repo.root().join(SIGNERS)).unwrap();
    assert_eq!(repo.cli(&["check"]).0, 1);
    let key = repo.key("bob");
    let (code, said) = repo.cli(&["init", "--key", key.to_str().unwrap(), "--user", "bob"]);
    assert_eq!(code, 0, "{said}");
    let signers = fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
    let list = format!("[signer.\"bob\"]\nkeys = [\"{}\"]\n", repo.public("bob"));
    assert!(signers.ends_with(&list), "{signers}");
    assert_eq!(fs::read_to_string(repo.root().join(CONFIG)).unwrap(), FILES);
}

const ATTRIBUTES: &str = ".countersign/.gitattributes";

/// What `check` says in a new clone, made with these options of `git clone`.
fn check_in_clone(repo: &Fixture, name: &str, options: &[&str]) -> (PathBuf, Option<i32>, String) {
    let clone = repo.dir.path().join(name);
    let (from, to) = (repo.root(), clone.to_str().unwrap());
    let args = [&["clone", "-q"], options, &[from.to_str().unwrap(), to]].concat();
    run(repo.dir.path(), "git", &args);
    let (code, said) = check_in(repo, &clone);
    (clone, code, said)
}

fn check_in(repo: &Fixture, folder: &Path) -> (Option<i32>, String) {
    let out = repo.program(folder).arg("check").output().unwrap();
    let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    (out.status.code(), said)
}

#[test]
fn init_keeps_git_from_converting_line_ends() {
    both(|repo| {
        let key = repo.key("alice");
        let args = ["init", "--key", key.to_str().unwrap(), "--user", "alice"];
        let (code, said) = repo.cli(&args);
        assert_eq!(code, 0, "{said}");
        assert!(said.contains(&format!("created  {ATTRIBUTES}")), "{said}");
        repo.write(".gitattributes", "* text=auto eol=crlf\n");
        let config = format!("{FILES}'.gitattributes' = 'open'\n");
        repo.write(CONFIG, &config);
        repo.sign_all("alice");
        repo.commit("audit");
        let (code, said) = repo.cli(&["check"]);
        assert_eq!(code, 0, "{said}");

        // Git converts everything else in these clones.
        for (name, options) in [
            ("eol", &[][..]),
            ("autocrlf", &["-c", "core.autocrlf=true"]),
        ] {
            let (clone, code, said) = check_in_clone(repo, name, options);
            assert_eq!(code, Some(0), "{name}: {said}");
            let one = fs::read_to_string(clone.join("a/one.rs")).unwrap();
            assert!(one.ends_with("\r\n"), "{name}: {one:?}");
            assert_eq!(fs::read_to_string(clone.join(CONFIG)).unwrap(), config);
        }

        // One that somebody wrote themselves stays.
        repo.write(ATTRIBUTES, "* -text -diff\n");
        let (code, said) = repo.cli(&args);
        assert_eq!(code, 0, "{said}");
        assert!(said.contains(&format!("kept     {ATTRIBUTES}")), "{said}");
        let text = fs::read_to_string(repo.root().join(ATTRIBUTES)).unwrap();
        assert_eq!(text, "* -text -diff\n");
    });
}

/// The steps in `docs/records.md`, for a setup from before `init` wrote the attributes.
#[test]
fn a_converted_clone_is_repaired_with_the_attributes() {
    let repo = Fixture::audited("sha256");
    assert_eq!(repo.cli(&["check"]).0, 0);
    let (clone, code, said) = check_in_clone(&repo, "clone", &["-c", "core.autocrlf=true"]);
    assert_ne!(code, Some(0), "{said}");
    // Git knows files that are older than its index without reading them again, as in any clone of some age.
    let old = std::time::SystemTime::now() - Duration::from_secs(3600);
    for file in git_files(&clone) {
        let file = fs::File::options().write(true).open(clone.join(file));
        file.unwrap().set_modified(old).unwrap();
    }
    run(&clone, "git", &["update-index", "--refresh"]);

    repo.write(ATTRIBUTES, "* -text\n");
    repo.commit("attributes");
    run(&clone, "git", &["pull", "-q"]);
    let (code, said) = check_in(&repo, &clone);
    assert_ne!(code, Some(0), "{said}");
    let new = clone.join(RECORDS).join("not-committed");
    fs::write(&new, "").unwrap();
    let args = ["rm", "-r", "-q", "--cached", ".countersign"];
    run(&clone, "git", &args);
    let args = ["checkout", "-q", "HEAD", "--", ".countersign"];
    run(&clone, "git", &args);
    assert!(new.exists());
    fs::remove_file(new).unwrap();
    let (code, said) = check_in(&repo, &clone);
    assert_eq!(code, Some(0), "{said}");
}

fn git_files(folder: &Path) -> Vec<String> {
    let out = run(folder, "git", &["ls-files"]).stdout;
    let files = String::from_utf8(out).unwrap();
    files.lines().map(str::to_owned).collect()
}

#[test]
fn init_fills_in_the_manifests_and_lock_files_it_finds() {
    let repo = Fixture::new("sha256");
    fs::remove_file(repo.root().join(CONFIG)).unwrap();
    repo.write(".gitignore", "vendor/\n");
    repo.write("vendor/yarn.lock", "");
    repo.write("Cargo.lock", "");
    repo.commit("lock");
    // Not committed yet, but not ignored either.
    repo.write("web/pnpm-lock.yaml", "");
    let key = repo.key("alice");
    let args = ["init", "--key", key.to_str().unwrap(), "--user", "alice"];
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 0, "{said}");
    let text = fs::read_to_string(repo.root().join(CONFIG)).unwrap();
    let files = r#"
[files]
"**/Cargo.toml" = "warn"
"**/Cargo.lock" = "generated"
"**/pnpm-lock.yaml" = "generated"
".gitignore" = "open"
"a/" = "open"
"b/" = "open"
"web/" = "open"
"#;
    assert!(text.ends_with(files), "{text}");
    assert!(repo.report().undecided().is_empty());

    // A second run finds more, and still leaves the config alone.
    repo.write("go.sum", "");
    let (code, said) = repo.cli(&args);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains(&format!("kept     {CONFIG}")), "{said}");
    assert_eq!(fs::read_to_string(repo.root().join(CONFIG)).unwrap(), text);
}

fn press(app: &mut App, keys: &str) -> Flow {
    let mut flow = Flow::Stay;
    for key in keys.chars() {
        let code = match key {
            '\n' => KeyCode::Enter,
            '\t' => KeyCode::Tab,
            key => KeyCode::Char(key),
        };
        flow = app.key(KeyEvent::new(code, KeyModifiers::NONE));
    }
    flow
}

fn screen(app: &mut App) -> String {
    screen_at(app, 110)
}

fn screen_at(app: &mut App, width: u16) -> String {
    screen_of(app, width, 24)
}

fn screen_of(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    terminal.backend().to_string()
}

#[test]
fn the_tui_walks_the_waiting_files_and_shows_their_diff() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { changed() }\n");
    repo.write("a/two.rs", "fn two() { also() }\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let first = screen(&mut app);
    assert!(first.contains("● 2 to review"), "{first}");
    assert!(
        first.contains("changed()") && first.contains("since last audit"),
        "{first}"
    );

    assert_eq!(press(&mut app, "s"), Flow::Stay);
    press(&mut app, "a");
    // Marking goes on to the next file.
    let second = screen(&mut app);
    assert!(
        second.contains("marked") && second.contains("also()"),
        "{second}"
    );
    press(&mut app, "wtoo urgent\n");
    let third = screen(&mut app);
    assert!(
        third.contains("waive") && third.contains("sign 2 marked"),
        "{third}"
    );
    assert_eq!(press(&mut app, "q"), Flow::Stay);
    assert_eq!(press(&mut app, "n"), Flow::Stay);
    assert_eq!(press(&mut app, "s"), Flow::Sign);
}

/// The review of three changed files: `a/one.rs`, `a/two.rs` and `b/last.rs`, whose folder is closed.
fn three_to_review() -> (Fixture, App) {
    let repo = Fixture::new("sha256");
    repo.write(CONFIG, &FILES.replace("'open'", "'locked'"));
    repo.write("b/last.rs", "fn last() {}\n");
    repo.commit("more");
    repo.sign_all("alice");
    for (path, text) in [
        ("a/one.rs", "fn one() {\n    1;\n    1;\n}\n"),
        ("a/two.rs", "fn two() { 2 }\n"),
        ("b/last.rs", "fn last() { 3 }\n"),
    ] {
        repo.write(path, text);
    }
    repo.commit("edit");
    let mut app = checkout(&repo);
    press(&mut app, "znn");
    press(&mut app, "N");
    assert!(screen(&mut app).contains("╮╭ a/one.rs"));
    (repo, app)
}

/// Let the time pass in which a second `a` counts as part of the first.
fn read_on(app: &mut App) {
    screen(app);
    std::thread::sleep(Duration::from_millis(1100));
}

#[test]
fn a_mark_goes_on_to_the_next_file_below_and_then_from_the_top() {
    let (_repo, mut app) = three_to_review();
    press(&mut app, "n");
    press(&mut app, "a");
    // The folder of the next one is opened.
    let said = screen(&mut app);
    assert!(
        said.contains("╮╭ b/last.rs") && said.contains("● last.rs"),
        "{said}"
    );
    assert!(!said.contains("from the top"), "{said}");
    read_on(&mut app);
    press(&mut app, "a");
    let said = screen(&mut app);
    assert!(
        said.contains("╮╭ a/one.rs")
            && said.contains("Nothing to review below, so this goes on from the top."),
        "{said}"
    );
    // After the last one it stays, and there a second press takes the mark back.
    read_on(&mut app);
    press(&mut app, "a");
    let said = screen(&mut app);
    assert!(
        said.contains("╮╭ a/one.rs") && said.contains("Nothing left to review. Press s"),
        "{said}"
    );
    assert_eq!(app.bodies()[0].files.len(), 3);
    press(&mut app, "a");
    assert!(screen(&mut app).contains("╮╭ a/one.rs"));
    assert_eq!(app.bodies()[0].files.len(), 2);
}

#[test]
fn a_double_press_never_marks_the_file_that_comes_up() {
    let (repo, mut app) = three_to_review();
    // Also when the second press was there before the file was, and when the key is held down.
    press(&mut app, "aaa");
    assert_eq!(marked(&app), ["Audit a/one.rs"]);
    for _ in 0..3 {
        let said = screen(&mut app);
        assert!(
            said.contains("╮╭ a/two.rs") && said.contains("Press a once you have read it."),
            "{said}"
        );
        press(&mut app, "a");
    }
    // Or when something else changed between the two, or the button is clicked.
    pull(&repo, "b/other.rs", "// new\n");
    update(&repo, &mut app);
    press(&mut app, "a");
    click(&mut app, "a audited");
    assert_eq!(marked(&app), ["Audit a/one.rs"]);
    // Only the first press after a while counts, or one on a file that somebody chose.
    read_on(&mut app);
    press(&mut app, "a");
    assert_eq!(marked(&app), ["Audit a/one.rs", "Audit a/two.rs"]);
    press(&mut app, "kka");
    assert_eq!(marked(&app), ["Audit a/one.rs"]);
}

#[test]
fn only_a_goes_on_and_what_it_warns_about_stays() {
    let (_repo, mut app) = three_to_review();
    press(&mut app, "wsoon\n");
    assert!(screen(&mut app).contains("╮╭ a/one.rs"));
    press(&mut app, "xbad\n");
    assert!(screen(&mut app).contains("╮╭ a/one.rs"));

    // In an open file the next one is opened, and a second press leaves the warning there.
    press(&mut app, "\nfz");
    let said = screen(&mut app);
    assert!(said.contains("lines folded"), "{said}");
    press(&mut app, "a");
    for _ in 0..2 {
        let said = screen(&mut app);
        assert!(
            said.contains(" a/two.rs ") && !said.contains(" files ─"),
            "{said}"
        );
        assert!(
            said.contains("Marked a/one.rs as audited, but 3 lines are still folded away there."),
            "{said}"
        );
        press(&mut app, "a");
    }
    assert_eq!(marked(&app), ["Audit a/one.rs", "Withdraw a/one.rs bad"]);
}

#[test]
fn the_tui_shows_what_was_removed_and_marks_it() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen(&mut app);
    for part in [
        "● 1 to review",
        "✗ one.rs",
        "a/one.rs  mode 100644  removed",
        "fn one() {}",
        "removed since the audit of",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    press(&mut app, "a");
    assert!(screen(&mut app).contains("marked"));
    assert_eq!(press(&mut app, "s"), Flow::Sign);
}

/// What the review shows once `a/one.rs`, audited as it is, is gone.
fn screen_without(repo: &Fixture) -> String {
    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
    repo.git(&["rm", "-q", "--cached", "a/one.rs"]);
    let _ = fs::remove_file(repo.root().join("a/one.rs"));
    repo.commit("delete");
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    screen(&mut App::new(repo.repo(), repo.report(), "HEAD"))
}

#[test]
fn a_removed_empty_or_binary_file_is_described() {
    for (content, note) in [
        ("", "The removed file was empty."),
        ("a\0b", "Removed binary file, 3 bytes."),
    ] {
        let repo = Fixture::new("sha256");
        repo.write("a/one.rs", content);
        repo.commit("edit");
        let said = screen_without(&repo);
        assert!(said.contains(note), "{said}");
    }
}

#[test]
fn a_removed_submodule_is_described() {
    let repo = Fixture::new("sha1");
    fs::remove_file(repo.root().join("a/one.rs")).unwrap();
    let link = format!("160000,{},a/one.rs", "1".repeat(40));
    repo.git(&["update-index", "--cacheinfo", &link]);
    repo.git(&["commit", "-q", "-m", "link"]);
    let said = screen_without(&repo);
    assert!(said.contains("Removed submodule at commit"), "{said}");
    assert!(said.contains(&"1".repeat(40)), "{said}");
}

#[test]
fn a_removed_file_whose_content_is_missing_says_so() {
    let repo = Fixture::audited("sha256");
    let report = repo.report();
    let mut files = report.files.iter();
    let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
    let (folder, name) = file.entry.blob.split_at(2);
    let object = repo.root().join(".git/objects").join(folder).join(name);
    fs::remove_file(object).unwrap();
    // While the file is there, what it holds cannot be told.
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("of a/one.rs is not in this clone"), "{said}");

    repo.git(&["rm", "-q", "--cached", "a/one.rs"]);
    repo.git(&["commit", "-q", "-m", "delete"]);
    let said = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    assert!(said.contains("is not in this clone"), "{said}");
}

#[test]
fn the_tui_withdraws_the_last_audit_along_with_signing_the_fix() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(screen(&mut app).contains("x withdraw"));
    press(&mut app, "xleaks");
    let said = screen(&mut app);
    assert!(
        said.contains("Withdraw the last audit") && said.contains("Why? leaks"),
        "{said}"
    );
    press(&mut app, "\n");
    let said = screen(&mut app);
    assert!(
        said.contains("sign 1 marked") && said.contains("● one.rs"),
        "{said}"
    );
    // A second press takes it off again, and an empty reason is not taken.
    press(&mut app, "x");
    assert!(!screen(&mut app).contains("marked"));
    press(&mut app, "x\nleaks\na");
    let said = screen(&mut app);
    assert!(said.contains("withdraw + marked"), "{said}");
    assert!(said.contains("sign 1 marked"), "{said}");
    assert_eq!(press(&mut app, "q"), Flow::Stay);
    assert_eq!(press(&mut app, "n"), Flow::Stay);
    assert_eq!(press(&mut app, "s"), Flow::Sign);
    for body in app.bodies() {
        record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    }
    assert_eq!(repo.waiting(), [""; 0]);

    repo.git(&["revert", "--no-edit", "HEAD"]);
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("withdrawn  a/one.rs") && said.contains(": leaks)"),
        "{said}"
    );
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert_eq!(press(&mut app, "w"), Flow::Stay);
    let said = screen(&mut app);
    assert!(said.contains("Only a new audit covers it again"), "{said}");
}

#[test]
fn content_audited_and_withdrawn_together_blocks() {
    let repo = Fixture::audited("sha256");
    // A clock ahead of this one, so that only the order they are signed in can tell the two apart.
    repo.sign_as("alice", Timestamp::now() + SignedDuration::from_hours(24));
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("bring it back");
    assert_eq!(repo.waiting(), ["a/one.rs"]);

    // The withdrawal goes first, because marking the only file waiting may move the cursor.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "xbad\na");
    let bodies = app.bodies();
    let [audit, withdrawal] = &bodies[..] else {
        panic!("{bodies:?}")
    };
    assert_eq!(audit.files[0].blob, withdrawal.files[0].blob);
    assert!(audit.created < withdrawal.created);
    for body in &bodies {
        record::sign(&repo.repo(), &repo.key("alice"), body, |_| true).unwrap();
    }
    let (code, said) = repo.cli(&["check"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("withdrawn  a/one.rs"), "{said}");
}

#[test]
fn the_tui_withdraws_only_what_was_audited() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(!screen(&mut app).contains("x withdraw"));
    press(&mut app, "x");
    let said = screen(&mut app);
    assert!(
        said.contains("There is no audit to withdraw here"),
        "{said}"
    );
    press(&mut app, "gx");
    let said = screen(&mut app);
    assert!(said.contains("Select a file to withdraw"), "{said}");

    // What is there now can be withdrawn too, but only once.
    repo.sign_all("alice");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "jxbad\n");
    let bodies = app.bodies();
    assert_eq!(bodies.len(), 1);
    record::sign(&repo.repo(), &repo.key("alice"), &bodies[0], |_| true).unwrap();
    assert_eq!(repo.waiting(), [CONFIG]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "x");
    let said = screen(&mut app);
    assert!(
        said.contains("There is no audit to withdraw here"),
        "{said}"
    );
}

#[test]
fn the_help_fits() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "?");
    let said = screen(&mut app);
    for part in [
        "x  Withdrawn: the last audit was wrong.",
        "w  Waived: this version may ship although nobody",
        "⊘ withdrawn",
        "nobody has to read it",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    press(&mut app, &"j".repeat(30));
    let said = screen(&mut app);
    assert!(said.contains("Hold shift to select text."), "{said}");
    // On a small screen the rest of it is further down.
    assert!(!screen_at(&mut app, 80).contains("nobody has to read it"));
    for _ in 0..60 {
        press(&mut app, "j");
    }
    let said = screen_at(&mut app, 80);
    assert!(said.contains("nobody has to read it"), "{said}");
    press(&mut app, "?");
    assert!(!screen(&mut app).contains(" help ─"));
    // An open file has keys of its own.
    press(&mut app, "n\n?");
    let said = screen(&mut app);
    for part in ["In an open file", "nobody has to read it"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

/// The commit this was built from, or `unknown` where these sources are not a repository of their own.
fn built_from() -> String {
    let out = Command::new("git")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["rev-parse", "--show-prefix", "HEAD"])
        .output();
    let said = out.map(|out| String::from_utf8(out.stdout).unwrap());
    let said = said.unwrap_or_default();
    // The empty first line says that this is the top folder.
    said.strip_prefix('\n').unwrap_or("unknown").trim().into()
}

/// Whether anything the binary is made of differs from the commit.
fn sources_are_modified() -> bool {
    let out = Command::new("git")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--no-optional-locks", "status", "--porcelain", "--"])
        .args(["build.rs", "Cargo.toml", "Cargo.lock", "src"])
        .args([
            "crates/countersign-core/Cargo.toml",
            "crates/countersign-core/src",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    !out.stdout.is_empty()
}

#[test]
fn the_version_says_what_it_was_built_from() {
    let run = |flag| {
        let out = Command::new(env!("CARGO_BIN_EXE_countersign"))
            .current_dir(std::env::temp_dir())
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8(out.stdout).unwrap()
    };
    let said = run("-V");
    assert_eq!(said, run("--version"));
    let lines: Vec<&str> = said.lines().collect();
    let [version, commit, profile, rustc, built] = lines[..] else {
        panic!("{said}");
    };
    let expected = concat!("countersign ", env!("CARGO_PKG_VERSION"));
    assert_eq!(version, expected);
    let from = built_from();
    assert!(commit.starts_with(&format!("commit:  {from}")), "{said}");
    let modified = from != "unknown" && sources_are_modified();
    let says_modified = commit.ends_with(", with uncommitted changes");
    assert_eq!(says_modified, modified, "{said}");
    assert!(["profile: debug", "profile: release"].contains(&profile));
    assert!(rustc.starts_with("rustc:   rustc 1."), "{said}");
    let built = built.strip_prefix("built:   ").unwrap();
    assert!(built.ends_with('Z'), "{said}");
    assert!(built.parse::<Timestamp>().unwrap() <= Timestamp::now());
}

#[test]
fn the_tui_shows_the_details_of_the_version() {
    let repo = Fixture::new("sha256");
    let version = repo.cli(&["--version"]).1;
    let version = version.strip_prefix("countersign ").unwrap();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "V");
    let said = screen_at(&mut app, 160);
    for line in version.lines() {
        assert!(said.contains(line), "{line}: {said}");
    }
    // On a small screen a long line goes on below, and nothing of it is lost.
    let said = screen_at(&mut app, 40);
    let rows = said
        .lines()
        .skip_while(|row| !row.contains("╭ countersign"));
    let rows = rows.filter_map(|row| row.split('│').nth(1));
    let shown: String = rows.flat_map(str::split_whitespace).collect();
    let all: String = version.split_whitespace().collect();
    assert!(shown.starts_with(&all), "{all}: {said}");
    press(&mut app, "q");
    assert!(!screen(&mut app).contains("profile:"));
    // It opens from a file too, and a click closes it.
    press(&mut app, "n\nV");
    assert!(screen(&mut app).contains("profile:"));
    app.mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 0,
        row: 0,
        modifiers: KeyModifiers::NONE,
    });
    assert!(!screen(&mut app).contains("profile:"));
}

#[test]
fn the_tui_does_not_mark_folders() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "ga");
    let said = screen(&mut app);
    assert!(said.contains("Folders cannot be marked"), "{said}");
}

#[test]
fn a_file_never_audited_is_shown_whole() {
    let repo = Fixture::new("sha256");
    let report = repo.report();
    assert!(report.files.iter().any(|file| file.state == State::New));
    let mut app = App::new(repo.repo(), report, "HEAD");
    press(&mut app, "nnn");
    let said = screen(&mut app);
    assert!(
        said.contains("fn one() {}") && said.contains("never audited"),
        "{said}"
    );
}

#[test]
fn the_first_signature_must_cover_the_signers() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert_eq!(press(&mut app, "as"), Flow::Stay);
    let said = screen(&mut app);
    assert!(said.contains("no signature counts"), "{said}");
    assert_eq!(press(&mut app, "Nnas"), Flow::Sign);
}

#[test]
fn nothing_hides_past_the_edge_of_the_pane() {
    let repo = Fixture::audited("sha256");
    let long = format!("fn one() {{}} //{}evil()\n", " ".repeat(200));
    repo.write("a/one.rs", &long);
    repo.write("a/three.rs", &long);
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let diff = screen(&mut app);
    assert!(
        diff.contains("since last audit") && diff.contains("evil()"),
        "{diff}"
    );
    press(&mut app, "n");
    let whole = screen(&mut app);
    assert!(
        whole.contains("a/three.rs") && whole.contains("evil()"),
        "{whole}"
    );
}

/// The row and column where `text` is on the screen.
fn find(said: &str, text: &str) -> (u16, u16) {
    let found = said.lines().enumerate().find_map(|(row, line)| {
        let line = line.trim_matches('"');
        let at = line.find(text)?;
        Some((row as u16, line[..at].chars().count() as u16))
    });
    found.unwrap_or_else(|| panic!("no {text}: {said}"))
}

fn mouse(app: &mut App, kind: MouseEventKind, (row, column): (u16, u16)) -> Flow {
    app.mouse(MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

fn click(app: &mut App, text: &str) -> Flow {
    let at = find(&screen(app), text);
    mouse(app, MouseEventKind::Down(MouseButton::Left), at)
}

/// A waiting file of 200 numbered lines among 60 that are audited, and one after them all.
fn long() -> Fixture {
    let repo = Fixture::new("sha256");
    for index in 0..60 {
        repo.write(&format!("a/f{index:02}.rs"), "fn f() {}\n");
    }
    repo.commit("many");
    repo.sign_all("alice");
    let lines: String = (1..=200).map(|line| format!("// line {line}.\n")).collect();
    repo.write("a/f40.rs", &lines);
    repo.write("a/z.rs", &lines);
    repo.commit("edit");
    repo
}

#[test]
fn a_file_opens_and_scrolls_and_keeps_its_place() {
    let repo = long();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "n");
    let said = screen(&mut app);
    assert!(
        said.contains("a/z.rs") && said.contains(" files "),
        "{said}"
    );

    press(&mut app, "\n");
    let said = screen(&mut app);
    assert!(!said.contains(" files ─"), "{said}");
    assert!(
        said.contains("// line 1.") && said.contains("esc files"),
        "{said}"
    );
    press(&mut app, " JJ");
    let read = screen(&mut app);
    assert!(
        read.contains("// line 21.") && !read.contains("// line 20."),
        "{read}"
    );
    assert!(read.contains("% ─"), "{read}");

    // Marking opens the next file, and the one that was marked is as it was left.
    press(&mut app, "a");
    let other = screen(&mut app);
    assert!(
        other.contains("a/f40.rs") && !other.contains(" files ─"),
        "{other}"
    );
    press(&mut app, "hG");
    let back = screen(&mut app);
    assert!(
        back.contains("// line 21.") && !back.contains("// line 20."),
        "{back}"
    );

    press(&mut app, "\nG");
    let end = screen(&mut app);
    assert!(
        end.contains("// line 200.") && end.contains(" 100% "),
        "{end}"
    );
}

#[test]
fn a_changed_file_can_be_read_whole() {
    let repo = Fixture::new("sha256");
    let lines = |last: &str| "// same\n".repeat(40) + last;
    repo.write("a/one.rs", &lines("fn old() {}\n"));
    repo.commit("long");
    repo.sign_all("alice");
    repo.write("a/one.rs", &lines("fn new() {}\n"));
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(screen(&mut app).contains("fn old()"));
    press(&mut app, "f");
    let whole = screen(&mut app);
    assert!(
        whole.contains(" 41  fn new() {}")
            && whole.contains("f changes")
            && !whole.contains("fn old()"),
        "{whole}"
    );
    press(&mut app, "f");
    assert!(screen(&mut app).contains("fn old()"));
}

#[test]
fn the_arrows_pass_over_what_nobody_reviews() {
    let repo = Fixture::new("sha256");
    let config = format!("{FILES}'a/lock' = 'generated'\n'c.txt' = 'open'\n");
    repo.write(CONFIG, &config);
    repo.write("a/lock", "pinned\n");
    repo.write("a/zz.rs", "fn zz() {}\n");
    repo.write("c.txt", "outside\n");
    repo.commit("more");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "g");
    let mut seen = Vec::new();
    for _ in 0..12 {
        let said = screen(&mut app);
        let title = said.lines().nth(1).unwrap().split("╮╭ ").nth(1).unwrap();
        seen.push(title.split(' ').next().unwrap().to_owned());
        press(&mut app, "j");
    }
    seen.dedup();
    let control = [".countersign/", CONFIG, SIGNERS];
    let scope = ["a/", "a/Cargo.toml", "a/one.rs", "a/two.rs", "a/zz.rs"];
    assert_eq!(seen, [&control[..], &scope[..]].concat());

    // The mouse still gets to the others, and they say why they are not reviewed.
    click(&mut app, "≡ lock");
    let said = screen(&mut app);
    assert!(said.contains("dependencies it pins instead"), "{said}");
    assert_eq!(press(&mut app, "a"), Flow::Stay);
    assert!(screen(&mut app).contains("Generated files are not signed."));
    click(&mut app, "· c.txt");
    press(&mut app, "k");
    let said = screen(&mut app);
    assert!(said.contains("╮╭ a/zz.rs"), "{said}");
}

#[test]
fn the_mouse_chooses_opens_scrolls_and_presses_keys() {
    let repo = long();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen(&mut app);
    let row = find(&said, "● f40.rs");

    // The wheel moves what is under it, and the tree stays there through a key for the file.
    mouse(&mut app, MouseEventKind::ScrollDown, (10, 60));
    assert!(!screen(&mut app).contains("+// line 1."));
    mouse(&mut app, MouseEventKind::ScrollDown, row);
    let moved = find(&screen(&mut app), "● f40.rs");
    assert_eq!(moved.0, row.0 - 3);
    press(&mut app, "f");
    assert_eq!(find(&screen(&mut app), "● f40.rs"), moved);

    click(&mut app, "✓ f38.rs");
    let said = screen(&mut app);
    assert!(
        said.contains("a/f38.rs") && said.contains(" files ─"),
        "{said}"
    );
    click(&mut app, "✓ f38.rs");
    let said = screen(&mut app);
    assert!(
        said.contains("fn f() {}") && !said.contains(" files ─"),
        "{said}"
    );
    click(&mut app, "esc files");
    assert!(screen(&mut app).contains(" files ─"));
    click(&mut app, "fn f() {}");
    assert!(!screen(&mut app).contains(" files ─"));
    press(&mut app, "h");

    click(&mut app, "n next");
    assert!(screen(&mut app).contains("╮╭ a/f40.rs"));
    press(&mut app, "a");
    assert!(screen(&mut app).contains("╮╭ a/z.rs"));
    press(&mut app, "g");
    click(&mut app, "▼ .countersign");
    assert!(screen(&mut app).contains("▶ .countersign"));
    assert_eq!(click(&mut app, "s sign 1 marked"), Flow::Sign);
}

#[test]
fn signing_keeps_the_place_in_the_tree() {
    let repo = long();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "a");
    for body in app.bodies() {
        record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    }
    // The other waiting file is open, some way down.
    press(&mut app, "n");
    screen(&mut app);
    press(&mut app, "\n    ");
    let read = screen(&mut app);
    let mut fresh = App::new(repo.repo(), repo.report(), "HEAD");
    fresh.resume(app);
    let said = screen(&mut fresh);
    let body = |said: &str| {
        said.lines()
            .skip(1)
            .take(20)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert!(
        read.contains("a/z.rs") && !read.contains("// line 1."),
        "{read}"
    );
    assert_eq!(body(&said), body(&read));

    press(&mut fresh, "h");
    press(&mut fresh, &"k".repeat(22));
    let said = screen(&mut fresh);
    assert!(
        said.contains("✓ f40.rs") && said.contains("audited by alice"),
        "{said}"
    );
}

#[test]
fn waiving_says_what_it_means_before_it_asks_why() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    // It asks even when the file is marked as audited, and that mark stays until there is an answer.
    press(&mut app, "aw");
    let said = screen(&mut app);
    assert!(said.contains("ship although nobody audited it"), "{said}");
    // A click must not lose what is typed.
    press(&mut app, "urgent");
    click(&mut app, "Waive this version");
    let long = "because ".repeat(40);
    press(&mut app, &long);
    assert!(screen(&mut app).contains("▏"));
    press(&mut app, "\n");
    let said = screen(&mut app);
    assert!(
        said.contains("not signed yet: urgentbecause") && said.contains("s sign 1 marked"),
        "{said}"
    );
}

#[test]
fn the_status_line_spells_out_a_reason_and_a_signer() {
    let by = "by ali⟨U+000D⟩ce⟨U+001B⟩[2K⟨U+202E⟩ on ";
    let repo = Fixture::new("sha256");
    let table = r#""ali\rce\u001b[2K\u202e""#;
    repo.write(SIGNERS, &repo.signer("alice").replace("alice", table));
    repo.sign_all("alice");
    let sign = |kind| {
        let report = repo.report();
        let mut files = report.files.iter();
        let file = files.find(|file| file.entry.path == "a/one.rs").unwrap();
        let body = report.body(kind, Some(HIDDEN.to_owned()), &[file]);
        record::sign(&repo.repo(), &repo.key("alice"), &body, |_| true).unwrap();
    };
    // Step to the file, since a review starts on one that waits.
    let shows = |parts: &[&str]| {
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, "g");
        while !screen(&mut app).contains("╭ a/one.rs ") {
            let before = screen(&mut app);
            press(&mut app, "j");
            assert_ne!(screen(&mut app), before, "a/one.rs is not in the tree");
        }
        let said = screen_at(&mut app, 200);
        let line = said.lines().find(|line| line.contains(parts[0]));
        let line = line.unwrap_or_else(|| panic!("{said}"));
        assert!(parts.iter().all(|part| line.contains(part)), "{said}");
    };

    shows(&[" audited by ", by]);
    sign(Kind::Withdraw);
    shows(&[" withdrawn by ", by, &format!(": {SHOWN}")]);
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    sign(Kind::Waive);
    shows(&[" waived by ", by, &format!(": {SHOWN}")]);
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("delete");
    sign(Kind::Waive);
    shows(&[" removal waived by ", by, &format!(": {SHOWN}")]);
}

#[test]
fn a_status_line_too_long_for_its_rows_says_that_it_is_cut() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    // Every row of a screen 110 columns wide.
    let drawn = |reason: &str, height: u16| -> Vec<String> {
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, &format!("w{reason}\n"));
        let said = screen_of(&mut app, 110, height);
        let rows = said.lines().map(|row| row.trim_matches('"').trim_end());
        rows.map(str::to_owned).collect()
    };
    // The rows between the preview and the keys.
    let status = |reason: &str, height: u16| {
        let mut rows = drawn(reason, height);
        assert!(rows.pop().unwrap().contains("s sign 1 marked"), "{rows:?}");
        let start = rows
            .iter()
            .position(|row| row.starts_with(" marked as waived"));
        rows.split_off(start.unwrap())
    };
    let start = " marked as waived, not signed yet: ";
    let fits = 4 * 110 - 3 - start.len();

    let whole = status(&format!("{}END", "x".repeat(fits - 3)), 24);
    assert_eq!(whole.len(), 4);
    assert!(whole[3].ends_with("xEND"), "{whole:?}");
    assert!(!whole.concat().contains('…'), "{whole:?}");

    let long = format!("{}END", "x".repeat(fits - 2));
    let cut = status(&long, 24);
    assert_eq!(cut[..2], whole[..2]);
    assert_eq!(cut[2..], ["…", " D"]);

    // A `…` of the reason's own, alone in its row, does not look like the mark.
    let own = status(&format!("{}…", "x".repeat(fits - 109)), 24);
    assert_eq!(own[3], " …");

    // A screen too low for four rows cuts more, and still says so.
    assert_eq!(status(&long, 5), [&whole[0], "…", " D"]);
    assert_eq!(status(&long, 4), [&whole[0], "…"]);

    // With one row for it, or none, the mark is all that is left.
    for height in [3, 2] {
        let rows = drawn(&long, height);
        let [.., last, keys] = &rows[..] else {
            panic!("{rows:?}")
        };
        assert_eq!(last, "…", "{rows:?}");
        assert!(keys.contains("s sign 1 marked"), "{rows:?}");
        assert!(!rows.concat().contains("xxx"), "{rows:?}");
    }
}

#[test]
fn the_file_list_draws_nothing_outside_its_pane_on_a_low_screen() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "wx\n");
    // At 3 rows the pane has none, at 4 one border, at 5 both, and at 6 one row between them.
    for height in 3..=6 {
        let said = screen_of(&mut app, 110, height);
        let rows = said.lines().map(|row| row.trim_matches('"').trim_end());
        let rows: Vec<_> = rows.collect();
        let [.., above, status, keys] = &rows[..] else {
            panic!("{said}")
        };
        assert_eq!(*status, " marked as waived, not signed yet: x", "{said}");
        assert!(keys.contains("s sign 1 marked"), "{said}");
        if height >= 5 {
            let border = format!("╰{}╯", "─".repeat(40));
            assert!(above.starts_with(&border), "{said}");
        }
        // The row it has, once it has one, is that of the selected file.
        let listed = rows.iter().any(|row| row.contains(" one.rs"));
        assert_eq!(listed, height == 6, "{said}");
    }
}

#[test]
fn a_reason_not_signed_yet_is_spelled_out_and_signed_as_it_is() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "wsafe\u{202e}ly\n");
    let said = screen(&mut app);
    assert!(said.contains("not signed yet: safe⟨U+202E⟩ly"), "{said}");
    assert_eq!(app.bodies()[0].reason.as_deref(), Some("safe\u{202e}ly"));
}

#[test]
fn the_box_that_asks_why_spells_out_a_reason_and_signs_it_as_it_is() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("fix");
    for (key, kind) in [("w", Kind::Waive), ("x", Kind::Withdraw)] {
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, key);
        press(&mut app, "safe\u{202e}\u{200b}ly ");
        let said = screen(&mut app);
        // The space just typed is shown as it is, since it may yet be the end and is not signed then.
        assert!(said.contains("Why? safe⟨U+202E⟩⟨U+200B⟩ly ▏"), "{said}");
        press(&mut app, "so\n");
        let bodies = app.bodies();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0].kind, kind);
        let reason = bodies[0].reason.as_deref();
        assert_eq!(reason, Some("safe\u{202e}\u{200b}ly so"));
    }
}

/// What the review shows after `a/one.rs`, audited with `old` in it, comes to hold `new`.
fn screen_after(old: &[u8], new: &[u8]) -> String {
    let repo = Fixture::new("sha256");
    fs::write(repo.root().join("a/one.rs"), old).unwrap();
    repo.commit("old");
    repo.sign_all("alice");
    fs::write(repo.root().join("a/one.rs"), new).unwrap();
    repo.commit("new");
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    screen(&mut App::new(repo.repo(), repo.report(), "HEAD"))
}

#[test]
fn a_change_the_terminal_would_hide_is_shown() {
    let cases: [(&[u8], &[u8], &str, &str); 4] = [
        (b"x\xff\n", b"x\xfe\n", "-x⟨FF⟩", "+x⟨FE⟩"),
        (b"\tx\n", "⇥   x\n".as_bytes(), "-⇥   x", "+⟨U+21E5⟩   x"),
        (
            b"let x\n",
            "let x\u{3164}\n".as_bytes(),
            "-let x ",
            "+let x⟨U+3164⟩",
        ),
        (b"x\n", b"x", "-x ", "+x⟨no newline⟩"),
    ];
    for (old, new, removed, added) in cases {
        let said = screen_after(old, new);
        assert!(said.contains(removed) && said.contains(added), "{said}");
    }
}

#[test]
fn a_path_the_terminal_would_hide_is_shown_and_signed_as_it_is() {
    let paths = ["a/one\u{200b}.rs", "a/z\u{1b}\u{2028}/x\n.rs"];
    let repo = Fixture::audited("sha256");
    for path in paths {
        repo.write(path, "fn one() {}\n");
    }
    repo.commit("add");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let folder = "z⟨U+001B⟩⟨U+2028⟩";
    // Folders come first.
    let said = screen(&mut app);
    for part in [
        format!("▼ {folder} "),
        "◆ x⟨U+000A⟩.rs ".to_owned(),
        format!(" a/{folder}/x⟨U+000A⟩.rs "),
        "◆ one⟨U+200B⟩.rs ".to_owned(),
        "✓ one.rs ".to_owned(),
    ] {
        assert!(said.contains(&part), "{part}: {said}");
    }
    press(&mut app, "h");
    let said = screen(&mut app);
    assert!(said.contains(&format!(" a/{folder}/ ")), "{said}");
    press(&mut app, "nana");
    let said = screen(&mut app);
    assert!(said.contains("sign 2 marked"), "{said}");
    let bodies = app.bodies();
    let mut signed: Vec<_> = bodies[0].files.iter().map(|pin| &pin.path).collect();
    signed.sort();
    assert_eq!(signed, paths);

    repo.sign_all("alice");
    assert_eq!(repo.waiting(), [""; 0]);
    repo.write(paths[0], "fn two() {}\n");
    repo.commit("edit");
    let said = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    let title = " a/one⟨U+200B⟩.rs  since last audit ";
    assert!(said.contains(title), "{said}");
    fs::remove_file(repo.root().join(paths[0])).unwrap();
    repo.commit("delete");
    let said = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    let title = " a/one⟨U+200B⟩.rs  mode 100644  removed ";
    assert!(said.contains(title), "{said}");
}

/// The titles over a note, where there is no text to show.
#[test]
fn a_path_the_terminal_would_hide_is_shown_over_a_note() {
    let path = "a/a\u{200b}";
    let check = |app: &mut App, title: &str, note: &str| {
        let said = screen(app);
        for part in [&format!(" a/a⟨U+200B⟩{title} "), note] {
            assert!(said.contains(part), "{part}: {said}");
        }
    };
    let open = |repo: &Fixture| App::new(repo.repo(), repo.report(), "HEAD");

    let repo = Fixture::audited("sha1");
    let link = format!("160000,{},{path}", "1".repeat(40));
    repo.git(&["update-index", "--add", "--cacheinfo", &link]);
    repo.git(&["commit", "-q", "-m", "link"]);
    check(&mut open(&repo), "", "Submodule at commit");

    let repo = Fixture::audited("sha256");
    repo.write(path, "a\0b");
    repo.commit("add");
    check(&mut open(&repo), "", "Binary file, 3 bytes.");
    repo.sign_all("alice");
    repo.git(&["update-index", "--chmod=+x", path]);
    repo.git(&["commit", "-q", "-m", "mode"]);
    let same = "Same content as the last audit.";
    check(&mut open(&repo), "  mode 100755", same);

    // Its content goes missing once the review is open.
    let mut app = open(&repo);
    let blob = blob_of(&repo, path);
    let (folder, name) = blob.split_at(2);
    let object = repo.root().join(".git/objects").join(folder).join(name);
    fs::remove_file(object).unwrap();
    check(&mut app, "", "is not in this clone");
}

/// The rows inside the preview, on a screen 80 columns wide.
fn preview_rows(said: &str) -> Vec<String> {
    let rows = said.lines().skip(2).take(20);
    rows.map(|row| {
        let row = row.trim_matches('"').chars().skip(31).take(48);
        row.collect::<String>().trim_end().to_owned()
    })
    .collect()
}

#[test]
fn a_path_too_long_for_the_screen_is_wrapped_and_its_name_marked_as_cut() {
    let folder = "a/deeper/folder/inside";
    let twin = format!("{folder}/one_name_of_a_usual_length.rs");
    let path = format!("{folder}/one_name_of_a_usual_length\u{200b}.rs");
    let repo = Fixture::audited("sha256");
    repo.write(&twin, "fn one() {}\n");
    repo.write(&path, "fn one() {}\n");
    repo.commit("add");
    for path in [&twin, &path] {
        repo.git(&["update-index", "--chmod=+x", path]);
    }
    repo.git(&["commit", "-q", "-m", "mode"]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let mut titles = Vec::new();
    for _ in 0..2 {
        let said = screen_at(&mut app, 80);
        assert_eq!(said.matches("◆ one_name_of_a_u").count(), 2, "{said}");
        assert_eq!(said.matches('…').count(), 2, "{said}");
        assert!(said.contains("fn one() {}"), "{said}");
        let rows = preview_rows(&said);
        let title = rows.iter().take_while(|row| !row.starts_with('─'));
        titles.push(title.map(String::as_str).collect::<String>());
        press(&mut app, "n");
    }
    titles.sort();
    let whole = format!("{folder}/one_name_of_a_usual_length⟨U+200B⟩.rs  mode 100755");
    assert_eq!(titles, [format!("{twin}  mode 100755"), whole.clone()]);

    // With room for both, neither is cut.
    press(&mut app, "G");
    let said = screen_at(&mut app, 200);
    assert!(said.contains("◆ one_name_of_a_usual_length⟨U+200B⟩.rs "));
    assert!(!said.contains('…'), "{said}");
}

#[test]
fn a_space_that_ends_a_wrapped_row_is_told_from_a_cell_left_empty() {
    // 47 cells of the 48 there are, so the wide character starts the next row either way.
    let start = format!("a/{}", "x".repeat(45));
    let repo = Fixture::audited("sha256");
    repo.write(&format!("{start}漢.rs"), "fn one() {}\n");
    repo.write(&format!("{start} 漢.rs"), "fn one() {}\n");
    repo.commit("add");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let mut firsts = Vec::new();
    for _ in 0..2 {
        let said = screen_at(&mut app, 80);
        let rows = preview_rows(&said);
        assert!(rows[1].starts_with('漢'), "{said}");
        firsts.push(rows[0].clone());
        press(&mut app, "n");
    }
    firsts.sort();
    assert_eq!(firsts, [start.clone(), format!("{start}↴")]);
}

#[test]
fn a_name_cut_before_a_wide_character_has_the_cell_left_empty_marked() {
    let repo = Fixture::audited("sha256");
    // The wide character starts in the last cell before the `…`, then one cell sooner.
    let start = "x".repeat(20);
    repo.write(&format!("a/{start}漢漢.rs"), "fn one() {}\n");
    repo.write(&format!("a/{}漢漢漢.rs", &start[1..]), "fn one() {}\n");
    repo.commit("add");
    let said = screen_at(&mut App::new(repo.repo(), repo.report(), "HEAD"), 80);
    assert!(said.contains(&format!("◆ {start}↴…")), "{said}");
    assert!(said.contains(&format!("◆ {}漢…", &start[1..])), "{said}");
}

#[test]
fn a_path_longer_than_the_preview_leaves_room_for_the_file() {
    let path = format!("a/{}one.rs", "\u{200b}".repeat(60));
    let repo = Fixture::audited("sha256");
    repo.write(&path, "fn one() {}\n");
    repo.commit("add");
    repo.git(&["update-index", "--chmod=+x", &path]);
    repo.git(&["commit", "-q", "-m", "mode"]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let said = screen_at(&mut app, 80);
    let rows = preview_rows(&said);
    assert!(rows[0].starts_with("a/⟨U+200B⟩"), "{said}");
    assert_eq!(rows[7], "…", "{said}");
    assert!(rows[8].ends_with("mode 100755"), "{said}");
    assert!(rows[9].starts_with('─'), "{said}");
    assert!(rows[10].contains("fn one() {}"), "{said}");
}

#[test]
fn only_a_mode_change_is_called_the_same_content() {
    for content in ["fn one() {}\n", "a\0b"] {
        let repo = Fixture::new("sha256");
        repo.write("a/one.rs", content);
        repo.commit("old");
        repo.sign_all("alice");
        repo.git(&["update-index", "--chmod=+x", "a/one.rs"]);
        repo.git(&["commit", "-q", "-m", "mode"]);
        let said = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
        for part in ["a/one.rs  mode 100755", "Same content as the last audit."] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
    let said = screen_after(b"a\0b", b"a\0c");
    assert!(said.contains("Binary file, 3 bytes."), "{said}");
}

/// Git can give two contents of a control file one blob ID, because it filters what it hashes.
#[test]
fn a_control_file_that_differs_only_on_disk_shows_its_change() {
    let repo = Fixture::audited("sha256");
    repo.git(&["config", "core.autocrlf", "input"]);
    repo.write(CONFIG, &FILES.replace('\n', "\r\n"));
    assert_eq!(repo.waiting(), [CONFIG]);
    let said = screen(&mut App::new(repo.repo(), repo.report(), "HEAD"));
    assert!(said.contains("+[files]␍"), "{said}");
}

/// The review of what is checked out, as `run` opens it.
fn checkout(repo: &Fixture) -> App {
    let checkout = repo.repo().checkout().unwrap();
    App::new(repo.repo(), repo.report(), "HEAD").on(checkout)
}

#[test]
fn a_file_that_is_not_committed_is_shown_as_it_is_and_cannot_be_signed() {
    both(|repo| {
        repo.sign_all("alice");
        repo.commit("audit");
        assert!(repo.repo().checkout().unwrap().uncommitted.is_empty());
        repo.write("a/one.rs", "fn one() { fixed() }\n");
        repo.write("a/new one.rs", "fn untracked() {}\n");
        let mut app = checkout(repo);
        let said = screen_at(&mut app, 140);
        assert!(said.contains("✎ 2 not committed"), "{said}");
        click(&mut app, "✓ one.rs");
        let said = screen(&mut app);
        for part in ["fixed()", "not committed  since last audit", "✎"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        press(&mut app, "a");
        let said = screen(&mut app);
        assert!(said.contains("there is nothing to sign"), "{said}");
        assert_eq!(press(&mut app, "q"), Flow::Quit);

        // Once it is committed it can be.
        repo.commit("fix");
        assert_eq!(press(&mut app, "r"), Flow::Reload);
        let old = std::mem::replace(&mut app, checkout(repo));
        assert_eq!(app.resume(old), [""; 0]);
        assert!(screen(&mut app).contains("fixed()"));
        press(&mut app, "a");
        let said = screen(&mut app);
        assert!(
            said.contains("a/new one.rs") && said.contains("sign 1 marked"),
            "{said}"
        );
    });
}

#[test]
fn a_file_deleted_in_the_checkout_says_so() {
    let repo = Fixture::new("sha256");
    fs::remove_file(repo.root().join("a/one.rs")).unwrap();
    let mut app = checkout(&repo);
    press(&mut app, "nnn");
    let said = screen(&mut app);
    assert!(said.contains("Deleted in the checkout"), "{said}");
}

#[test]
fn a_checkout_behind_the_main_branch_says_so() {
    let repo = Fixture::new("sha256");
    repo.git(&["branch", "main"]);
    repo.git(&["checkout", "-q", "main"]);
    repo.commit("one more");
    repo.git(&["checkout", "-q", "master"]);
    let says = |says: &str| {
        let found = repo.repo().checkout().unwrap();
        let mut app = App::new(repo.repo(), repo.report(), "HEAD").on(found);
        let said = screen_at(&mut app, 140);
        assert!(said.contains(says), "{said}");
    };
    for (base, said) in [
        ("main", "1 behind main"),
        ("gone", "cannot compare with gone"),
    ] {
        repo.git(&["config", "countersign.base", base]);
        says(said);
    }
    repo.git(&["config", "countersign.base", "master"]);
    assert_eq!(repo.repo().checkout().unwrap().behind, Behind::No);

    // Without a word about it, the main branch of the clone counts.
    repo.git(&["config", "--unset", "countersign.base"]);
    assert_eq!(repo.repo().checkout().unwrap().behind, Behind::No);
    repo.git(&["remote", "add", "origin", "."]);
    says("main branch unknown");
    repo.git(&["fetch", "-q", "origin"]);
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    says("1 behind origin/main");
}

#[test]
fn reading_again_keeps_the_marks_that_still_fit() {
    let repo = Fixture::new("sha256");
    let mut app = checkout(&repo);
    press(&mut app, "ananana");
    assert!(screen(&mut app).contains("sign 4 marked"));
    repo.write("a/one.rs", "fn one() { changed() }\n");
    let old = std::mem::replace(&mut app, checkout(&repo));
    assert_eq!(app.resume(old), ["a/one.rs"]);
    assert!(screen(&mut app).contains("sign 3 marked"));
}

#[test]
fn folded_bodies_say_so_until_they_are_opened() {
    let repo = Fixture::audited("sha256");
    let body = |name: &str| format!("fn {name}(\n) {{\n    // of {name}\n    done()\n}}\n\n");
    repo.write("a/one.rs", &(body("first") + &body("second")));
    repo.commit("edit");
    // Never audited, so nothing in it is a change.
    repo.write("a/three.rs", &(body("third") + &body("fourth")));
    repo.commit("add");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "n\nz");
    let said = screen(&mut app);
    assert!(
        said.contains("fn third(") && said.contains("fn fourth("),
        "{said}"
    );
    assert!(!said.contains("// of"), "{said}");
    assert_eq!(said.matches("3 lines folded").count(), 2, "{said}");
    press(&mut app, "a");
    let said = screen(&mut app);
    assert!(
        said.contains("Marked a/three.rs as audited, but 6 lines are still folded away there."),
        "{said}"
    );
    press(&mut app, "h");
    click(&mut app, "three.rs");
    press(&mut app, "\n");
    screen(&mut app);
    press(&mut app, "jj\n");
    let said = screen(&mut app);
    assert!(
        said.contains("// of third") && !said.contains("// of fourth"),
        "{said}"
    );
    // Folding never hides a change.
    press(&mut app, "N");
    let said = screen(&mut app);
    assert!(
        said.contains("// of first") && said.contains("// of second"),
        "{said}"
    );
}

#[test]
fn the_outline_goes_to_what_is_chosen() {
    let repo = Fixture::new("sha256");
    let gap = "// gap\n".repeat(40);
    let text = format!("struct Top;\n{gap}impl Top {{\n    fn deep(&self) {{}}\n}}\n{gap}");
    repo.write("a/one.rs", &text);
    repo.commit("long");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    let said = screen(&mut app);
    for part in [
        " outline ",
        "type Top",
        "impl Top",
        "fn deep",
        " 1  struct Top;",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    press(&mut app, "oG\n");
    let said = screen(&mut app);
    assert!(said.contains("43      fn deep(&self) {}"), "{said}");
    click(&mut app, "type Top");
    assert!(screen(&mut app).contains(" 1  struct Top;"));

    // A narrow screen has it only while something is chosen from it.
    assert!(screen_at(&mut app, 58).contains(" outline ─"));
    assert!(!screen_at(&mut app, 57).contains(" outline ─"));
    press(&mut app, "o");
    assert!(screen_at(&mut app, 57).contains(" outline ─"));
    press(&mut app, "o");
    assert!(!screen_at(&mut app, 57).contains(" outline ─"));
}

/// The file of `long_outline`, as the screen has it without the message and the keys.
fn panes(app: &mut App) -> String {
    let said = screen(app);
    let rows: Vec<&str> = said.lines().take(22).collect();
    rows.join("\n")
}

/// A file with three functions far apart, whose first line changed since the audit.
fn long_outline() -> (Fixture, App) {
    let repo = Fixture::new("sha256");
    let gap = "// gap\n".repeat(40);
    let text = format!("{gap}fn low() {{}}\n{gap}fn mid() {{}}\n{gap}fn high() {{}}\n{gap}");
    repo.write("a/one.rs", &format!("fn old() {{}}\n{text}"));
    repo.commit("long");
    repo.sign_all("alice");
    repo.write("a/one.rs", &format!("fn top() {{}}\n{text}"));
    repo.commit("edit");
    let app = checkout(&repo);
    (repo, app)
}

#[test]
fn the_file_scrolls_along_with_the_outline() {
    let (_repo, mut app) = long_outline();
    press(&mut app, "l");
    let esc = |app: &mut App| app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    // It opens at a line that was taken out, and the others are at a line in the middle and at a name.
    for to_start in ["", "JJJJJJJJJJjjj", "JJJJJJJJJJJJJJJJJJJJJJJJJJJJ"] {
        screen(&mut app);
        for key in to_start.chars() {
            press(&mut app, &key.to_string());
            screen(&mut app);
        }
        let before = panes(&mut app);
        press(&mut app, "o");
        let said = screen(&mut app);
        assert!(
            said.contains("esc go back") && said.contains("enter stay there"),
            "{said}"
        );
        press(&mut app, "G");
        let said = panes(&mut app);
        assert!(said.contains("fn high() {}"), "{said}");
        press(&mut app, "k");
        let said = panes(&mut app);
        assert!(
            said.contains("fn mid() {}") && !said.contains("fn high() {}"),
            "{said}"
        );
        // Nothing is remembered of a look.
        esc(&mut app);
        assert_eq!(app.state(), Doing::File);
        assert_eq!(panes(&mut app), before);
        assert!(!screen(&mut app).contains("ctrl-o"));
    }

    // Whoever stays can still go back, also after scrolling on from the name.
    let before = panes(&mut app);
    press(&mut app, "oG");
    screen(&mut app);
    press(&mut app, "J");
    let there = panes(&mut app);
    press(&mut app, "\n");
    assert_eq!(app.state(), Doing::File);
    let text = |said: &str| {
        let rows = said.lines().skip(2).map(|row| row.chars().take(60));
        let rows = rows.map(String::from_iter);
        rows.collect::<Vec<_>>()
    };
    assert_eq!(text(&panes(&mut app)), text(&there));
    ctrl(&mut app, 'o');
    assert_eq!(panes(&mut app), before);

    // The wheel goes through it as the keys do, and a click stays at what it chose.
    let at = find(&screen(&mut app), "fn mid");
    mouse(&mut app, MouseEventKind::ScrollDown, at);
    assert_eq!(app.state(), Doing::Outline);
    assert!(panes(&mut app).contains("fn high() {}"));
    click(&mut app, "esc go back");
    assert_eq!(panes(&mut app), before);
    mouse(&mut app, MouseEventKind::ScrollDown, at);
    let below = (at.0 + 5, at.1);
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), below);
    assert_eq!(app.state(), Doing::File);
    assert_eq!(panes(&mut app), before);
    mouse(&mut app, MouseEventKind::ScrollDown, at);
    click(&mut app, "fn mid");
    assert_eq!(app.state(), Doing::File);
    assert!(panes(&mut app).contains("fn mid() {}"));
    ctrl(&mut app, 'o');
    assert_eq!(panes(&mut app), before);

    // A click goes to the marked name too, after scrolling away from it.
    mouse(&mut app, MouseEventKind::ScrollDown, at);
    for _ in 0..30 {
        screen(&mut app);
        press(&mut app, "K");
    }
    let high = |app: &mut App| panes(app).matches("fn high").count();
    assert_eq!((app.state(), high(&mut app)), (Doing::Outline, 1));
    click(&mut app, "fn high");
    assert_eq!((app.state(), high(&mut app)), (Doing::File, 2));
    ctrl(&mut app, 'o');
    assert_eq!(panes(&mut app), before);
}

#[test]
fn a_look_through_the_outline_ends_with_the_file_or_when_that_changes() {
    let (repo, mut app) = long_outline();
    screen(&mut app);
    press(&mut app, "lo");
    press(&mut app, "G");
    assert!(panes(&mut app).contains("fn high() {}"));
    // Something else changed: the look goes on, and still goes back.
    repo.write("b/other.rs", "// other\n");
    repo.commit("other");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Outline);
    press(&mut app, "q");
    assert!(panes(&mut app).contains("fn top() {}"));

    // This file changed: there is no way back to what it was, so the reader stays.
    press(&mut app, "oG");
    screen(&mut app);
    let text = fs::read_to_string(repo.root().join("a/one.rs")).unwrap();
    repo.write("a/one.rs", &(text + "// more\n"));
    repo.commit("edit");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::File);
    assert!(panes(&mut app).contains("fn high() {}"));
}

#[test]
fn a_look_through_the_outline_does_not_go_on_in_another_file() {
    // The review falls back to the config, which was shown, when the file that was looked through is gone.
    let repo = Fixture::new("sha256");
    repo.write("a/one.rs", "fn one() {}\n");
    repo.write("a/two.rs", "fn two() {}\nfn three() {}\n");
    repo.commit("two");
    let mut app = checkout(&repo);
    assert!(screen(&mut app).contains("version = 1"));
    press(&mut app, "G");
    assert!(screen(&mut app).contains("fn two() {}"));
    press(&mut app, "loG");
    assert_eq!(app.state(), Doing::Outline);
    fs::remove_file(repo.root().join("a/two.rs")).unwrap();
    repo.commit("gone");
    update(&repo, &mut app);
    press(&mut app, "l");
    let said = screen(&mut app);
    assert!(said.contains("version = 1"), "{said}");
    assert_eq!(app.state(), Doing::File, "{said}");
    assert!(!said.contains("esc go back"), "{said}");
}

#[test]
fn the_tree_view_has_the_outline_too() {
    let (_repo, mut app) = long_outline();
    let said = screen(&mut app);
    for part in [" files ", " outline ", "fn mid", "fn top() {}"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // The text keeps 40 columns beside it.
    let has = |app: &mut App, width| screen_at(app, width).contains(" outline ─");
    assert!(has(&mut app, 94) && !has(&mut app, 92));
    // A folder defines nothing.
    press(&mut app, ".g");
    assert!(!screen(&mut app).contains(" outline "));
}

/// A file whose names some or all may use, and one that uses them.
fn visible_names() -> Fixture {
    let repo = Fixture::new("sha256");
    let text =
        "pub struct Top;\npub(crate) fn some() {}\nmod own {}\nconst N: u8 = 1;\nimpl Top {}\n";
    repo.write("a/one.rs", text);
    repo.write(
        "b/uses.rs",
        "// some\nfn go(_: Top) {\n    some(some());\n}\n",
    );
    repo.commit("names");
    repo
}

#[test]
fn the_outline_shows_who_can_use_a_name_and_how_often_it_is_used() {
    let repo = visible_names();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    let row = |said: &str, text: &str| {
        let rows = said.lines().filter_map(|row| row.rsplit('│').nth(1));
        let row = rows.into_iter().find(|row| row.contains(text));
        let row = row.unwrap_or_else(|| panic!("no {text}: {said}"));
        row.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    // No numbers until the names are read, which a key may come before.
    let said = screen(&mut app);
    assert_eq!(row(&said, "■ type Top"), "■ type Top");

    // Each kind has the color of such a name in code, and another one than the rest.
    let mut terminal = Terminal::new(TestBackend::new(110, 24)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let color = |text: &str| {
        let (row, column) = find(&said, text);
        buffer[(column + 3, row)].fg
    };
    let kinds = [
        "│■ type",
        "│□ fn",
        "│  mod own",
        "│  const N",
        "│  impl Top",
    ]
    .map(color);
    for (at, color) in kinds.iter().enumerate() {
        assert!(!kinds[..at].contains(color), "{kinds:?}");
    }
    let (at, column) = find(&said, "struct Top");
    assert_eq!(buffer[(column + 7, at)].fg, kinds[0]);

    press(&mut app, "oj");
    assert!(screen(&mut app).contains("u uses"));
    let said = press_with_names(&mut app, KeyCode::Char('u'));
    for part in [
        " some: on 3 lines of 2 files ",
        "a/one.rs:2  fn  pub(crate) fn some() {}",
        "b/uses.rs:3  some(some());",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // It goes back to the outline, which has the numbers now.
    press(&mut app, "q");
    assert_eq!(app.state(), Doing::Outline);
    let said = screen(&mut app);
    for (text, all) in [
        ("■ type Top", "■ type Top 3"),
        ("□ fn some", "□ fn some 3"),
        ("mod own", "mod own 1"),
        ("const N", "const N 1"),
        ("impl Top", "impl Top"),
    ] {
        assert_eq!(row(&said, text), all, "{said}");
    }
    // A use that is chosen ends the look, and two steps lead back to where that began.
    press(&mut app, "u");
    press(&mut app, "j\n");
    assert_eq!(app.state(), Doing::File);
    assert!(screen(&mut app).contains(" b/uses.rs "));
    ctrl(&mut app, 'o');
    assert!(screen(&mut app).contains(" a/one.rs "));

    // An `impl` is no name.
    press(&mut app, "oGu");
    assert_eq!(app.state(), Doing::Outline);
    assert!(screen(&mut app).contains("Code does not use Top by its name."));

    // The numbers go before the names do.
    assert_eq!(row(&screen_at(&mut app, 58), "fn some"), "□ fn some 3");
    assert_eq!(row(&screen_at(&mut app, 24), "fn some"), "□ fn some");
}

#[test]
fn outline_prints_what_a_file_defines() {
    let repo = Fixture::new("sha256");
    let text = "struct Top;\nenum Two {\n    One,\n}\nimpl Top {\n\n\n\n\n    fn deep() {}\n}\n";
    repo.write("a/one.rs", text);
    // Not committed, and a control character in a name is spelled out.
    repo.write("a/new.toml", "[\"b\\tc\"]\n[\"d\u{202e}\"]\n");
    repo.write("a/none.rs", "// nothing\n");
    repo.write("a/words.txt", "fn no() {}\n");
    repo.write("a/binary.rs", "fn no() {}\0");
    let outline = |path| repo.cli(&["outline", path]);
    let all = " 1    type Top   2\n 2    type Two   1\n 5    impl Top\n10      fn deep  1\n";
    assert_eq!(outline("a/one.rs"), (0, all.to_owned()));
    let (code, said) = outline("a/new.toml");
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("⟨U+202E⟩") && !said.contains('\u{202e}'),
        "{said}"
    );
    let none = "a/none.rs defines nothing.\n";
    assert_eq!(outline("a/none.rs"), (0, none.to_owned()));
    for (path, why) in [
        ("a/words.txt", "its language is not known"),
        ("a/binary.rs", "is a binary file"),
        ("a/gone.rs", "no file a/gone.rs"),
        ("a", "no file a on disk"),
    ] {
        let (code, said) = outline(path);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{why}: {said}");
    }
}

#[test]
fn outline_marks_who_can_use_a_name_and_lists_its_uses() {
    let repo = visible_names();
    // As it is on disk, committed or not, but nothing that is ignored.
    repo.write("b/new.rs", "fn new() { some() }\n");
    repo.write(".gitignore", "*.log\n");
    repo.write("b/old.log", "some\n");
    let all = "\
1  ■ type Top  3
2  □ fn some   4
3    mod own   1
4    const N   1
5    impl Top
";
    assert_eq!(repo.cli(&["outline", "a/one.rs"]), (0, all.to_owned()));
    let uses = |name| repo.cli(&["outline", "a/one.rs", "--uses", name]);
    let lines = "\
a/one.rs:2  fn  pub(crate) fn some() {}
b/new.rs:1  fn new() { some() }
b/uses.rs:1  // some
b/uses.rs:3  some(some());
";
    assert_eq!(uses("some"), (0, lines.to_owned()));
    for (name, why) in [("go", "a/one.rs defines no go"), ("Top", "")] {
        let (code, said) = uses(name);
        assert_eq!(code, if why.is_empty() { 0 } else { 2 }, "{said}");
        assert!(said.contains(why), "{said}");
    }
    // An `impl` has no name of its own, and what is too large to be searched is said.
    repo.write("a/only.rs", "impl Top {}\n");
    let (code, said) = repo.cli(&["outline", "a/only.rs", "--uses", "Top"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("code does not use Top by its name"), "{said}");
    repo.write("b/large.txt", &"some\n".repeat(300_000));
    let (code, said) = repo.cli(&["outline", "a/one.rs"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("fn some   4") && said.contains("over 1 MiB"),
        "{said}"
    );
}

#[test]
fn outline_searches_the_file_it_is_about_whatever_that_is() {
    let repo = visible_names();
    repo.write(".gitignore", "*.gen.rs\n");
    let long = "x".repeat(1 << 20);
    for (path, name, rest) in [
        ("b/one.gen.rs", "ignored", ""),
        ("b/large.rs", "large", &*long),
    ] {
        repo.write(path, &format!("fn {name}() {{}}\n// {rest}\n"));
        let line = format!("{path}:1  fn  fn {name}() {{}}\n");
        assert_eq!(repo.cli(&["outline", path, "--uses", name]), (0, line));
        let all = format!("1    fn {name}  1\n");
        assert_eq!(repo.cli(&["outline", path]), (0, all));
    }
}

#[cfg(unix)]
#[test]
fn outline_searches_a_file_once_through_a_link_to_its_folder() {
    let repo = visible_names();
    std::os::unix::fs::symlink("a", repo.root().join("link")).unwrap();
    let direct = repo.cli(&["outline", "a/one.rs"]);
    assert_eq!(direct.0, 0, "{}", direct.1);
    assert_eq!(repo.cli(&["outline", "link/one.rs"]), direct);
}

#[test]
fn outline_goes_on_when_a_file_is_where_a_folder_was() {
    let repo = visible_names();
    repo.write("d/k.rs", "fn k() { some() }\n");
    repo.commit("folder");
    let before = repo.cli(&["outline", "a/one.rs"]);
    assert!(before.1.contains("fn some   4"), "{}", before.1);
    fs::remove_dir_all(repo.root().join("d")).unwrap();
    repo.write("d", "now a file\n");
    let (code, said) = repo.cli(&["outline", "a/one.rs"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("fn some   3"), "{said}");
}

#[test]
fn define_prints_what_a_name_is() {
    let repo = linked();
    let define = |name| repo.cli(&["define", name]);
    let far = "b/deep/far.rs:3  fn\n  pub fn far()\n";
    assert_eq!(define("far"), (0, far.to_owned()));
    let make = |line, side| format!("b/sides.rs:{line}  fn in {side}\n  fn make()\n");
    let both = format!("{}\n{}", make(3, "Left"), make(6, "Right"));
    assert_eq!(define("make"), (0, both.clone()));
    for (name, said) in [
        ("Left::make", make(3, "Left")),
        ("a::Right::make", make(6, "Right")),
        // There is no such thing in it, as with what it has from a trait.
        ("far::make", both),
    ] {
        assert_eq!(define(name), (0, said), "{name}");
    }
    for (name, why) in [
        ("String", "No definition of String in this repository."),
        (
            "String::make",
            "make is defined here, but no definition, file or folder is called String, so String::make may be from elsewhere.",
        ),
        ("x\u{202e}", "No definition of x⟨U+202E⟩ in"),
        ("", "No definition of"),
    ] {
        let (code, said) = define(name);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{said}");
    }

    // As it is on disk, with what a terminal hides spelled out, and the nearest first.
    repo.write(
        "a/new.rs",
        "/// A \u{202e}doc.\n///\n#[inline]\npub fn far(\n\ta: u8,\n) {\n    a\n}\n",
    );
    let new = "\
a/new.rs:4  fn
  /// A ⟨U+202E⟩doc.
  ///
  #[inline]
  pub fn far(
  ⇥   a: u8,
  )
";
    let from = |folder: &str| {
        let out = repo.program(&repo.root().join(folder));
        let out = { out }.args(["define", "far"]).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(from("a"), format!("{new}\n{far}"));
    assert_eq!(from("b"), format!("{far}\n{new}"));

    repo.write("b/large.rs", &"// far\n".repeat(200_000));
    let (code, said) = define("far");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("not searched for definitions"), "{said}");
}

/// Press a key that needs the names of the code, until they have been read.
fn press_with_names(app: &mut App, code: KeyCode) -> String {
    for _ in 0..600 {
        app.key(KeyEvent::new(code, KeyModifiers::NONE));
        let said = screen(app);
        if !said.contains("Still reading") {
            return said;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the names are not read");
}

/// Code in several files that names what is in others.
fn linked() -> Fixture {
    let repo = Fixture::new("sha256");
    repo.write(
        "a/one.rs",
        "/// Calls [`far`], see b/deep/far.rs:3.\nfn one() {\n    far();\n    Left::make();\n    make();\n}\n",
    );
    repo.write("b/deep/far.rs", "\n\npub fn far() {}\n");
    repo.write(
        "b/sides.rs",
        "struct Left;\nimpl Left {\n    fn make() {}\n}\nimpl Right {\n    fn make() {}\n}\n",
    );
    repo.commit("linked");
    repo
}

#[test]
fn a_name_leads_to_its_definition_and_back() {
    let repo = linked();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    // In a comment.
    click(&mut app, "far`]");
    let said = press_with_names(&mut app, KeyCode::Enter);
    assert!(
        said.contains(" b/deep/far.rs ") && said.contains("ctrl-o goes back"),
        "{said}"
    );
    app.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    assert!(screen(&mut app).contains(" a/one.rs "));

    // A path. Two clicks do what a click and `enter` do.
    click(&mut app, "deep/far.rs:3");
    click(&mut app, "deep/far.rs:3");
    assert!(screen(&mut app).contains(" b/deep/far.rs "));
    press_with_names(&mut app, KeyCode::Backspace);

    // What the code says a name belongs to decides between two.
    click(&mut app, "make();");
    let said = press_with_names(&mut app, KeyCode::Enter);
    assert!(said.contains(" b/sides.rs "), "{said}");
    press_with_names(&mut app, KeyCode::Backspace);
    let row = find(&screen(&mut app), "    make();");
    let at = (row.0, row.1 + 5);
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), at);
    let said = press_with_names(&mut app, KeyCode::Enter);
    for part in [
        "make: 2 definitions",
        "b/sides.rs:3  fn in Left  fn make() {}",
        "b/sides.rs:6  fn in Right  fn make() {}",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    press(&mut app, "j\n");
    assert!(screen(&mut app).contains(" b/sides.rs "));

    // Nothing is left of the way after going back all of it.
    press_with_names(&mut app, KeyCode::Backspace);
    let said = press_with_names(&mut app, KeyCode::Backspace);
    assert!(
        said.contains(" a/one.rs ") && said.contains("nowhere to go back"),
        "{said}"
    );
}

/// Click with the right button, until the names have been read.
fn right_click(app: &mut App, text: &str) -> String {
    for _ in 0..600 {
        let at = find(&screen(app), text);
        mouse(app, MouseEventKind::Down(MouseButton::Right), at);
        let said = screen(app);
        if !said.contains("Still reading") {
            return said;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the names are not read");
}

/// A function whose definition names two others.
fn explained() -> (Fixture, App) {
    let repo = Fixture::new("sha256");
    repo.write(
        "a/one.rs",
        "fn one() {\n    far(Near::new());\n    String::new();\n    gone()\n}\n",
    );
    repo.write(
        "b/far.rs",
        "/// Takes a [`Near`].\n#[inline]\npub fn far(\n    near: crate::near::Near,\n    rest: std::fs::Near,\n) -> u8 {\n    hidden()\n}\n",
    );
    repo.write(
        "b/near.rs",
        "/// Is close to `far`.\npub struct Near {\n    at: u8,\n}\nimpl Near {\n    fn new() -> Self {}\n}\n",
    );
    repo.commit("explained");
    let mut app = checkout(&repo);
    press(&mut app, "nnn\n");
    (repo, app)
}

#[test]
fn a_right_click_on_a_name_shows_what_defines_it() {
    let (_repo, mut app) = explained();
    let said = right_click(&mut app, "far(Near");
    assert_eq!(app.state(), Doing::Define, "{said}");
    for part in [
        "╭─ far ─",
        "b/far.rs:3  fn ",
        "/// Takes a [`Near`].",
        "#[inline]",
        "pub fn far(",
        "near: crate::near::Near,",
        ") -> u8 ",
        "enter to go there",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("hidden()"), "{said}");

    // A name in it opens in its place, and there is a way back. Nothing leads to the other `Near`.
    click(&mut app, "Near,");
    let said = screen(&mut app);
    for part in ["╭─ Near ─", "b/near.rs:2  type", "at: u8,"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    ctrl(&mut app, 'o');
    let (row, column) = find(&screen(&mut app), "fs::Near");
    let left = MouseEventKind::Down(MouseButton::Left);
    mouse(&mut app, left, (row, column + 5));
    assert!(screen(&mut app).contains("╭─ far ─"));
    assert_eq!(app.state(), Doing::Define);
    // The right button does the same there.
    right_click(&mut app, "Near`]");
    assert!(screen(&mut app).contains("╭─ Near ─"));

    // A place opens the file, and a click outside of the box closes it.
    click(&mut app, "b/near.rs:2");
    assert_eq!(app.state(), Doing::File);
    assert!(screen(&mut app).contains(" b/near.rs "));
    ctrl(&mut app, 'o');
    assert!(screen(&mut app).contains(" a/one.rs "));
    right_click(&mut app, "far(Near");
    mouse(&mut app, left, (1, 0));
    assert_eq!(app.state(), Doing::File);

    // Beside the tree it does not open the file.
    press(&mut app, "q");
    right_click(&mut app, "far(Near");
    assert_eq!(app.state(), Doing::Define);
    press(&mut app, "q");
    assert_eq!(app.state(), Doing::Tree);
}

#[test]
fn p_shows_the_chosen_name_and_tab_goes_through_what_it_names() {
    let (_repo, mut app) = explained();
    press(&mut app, "p");
    assert!(screen(&mut app).contains("Choose a name first"));
    click(&mut app, "far(Near");
    let said = press_with_names(&mut app, KeyCode::Char('p'));
    assert!(said.contains("╭─ far ─"), "{said}");
    // The place, the comment, and the type.
    press(&mut app, "\t\t\n");
    let said = screen(&mut app);
    assert!(said.contains("╭─ Near ─"), "{said}");
    press(&mut app, "\t\n");
    assert!(screen(&mut app).contains("╭─ far ─"));
    for name in ["Near", "far"] {
        app.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        assert!(screen(&mut app).contains(&format!("╭─ {name} ─")));
    }
    app.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert!(screen(&mut app).contains("the name you began with"));
    assert_eq!(app.state(), Doing::Define);
    // It is still at the type, so after it comes the place again.
    press(&mut app, "\t\n");
    assert_eq!(app.state(), Doing::File);
    assert!(screen(&mut app).contains(" b/far.rs "));

    // The outline has a chosen name too.
    ctrl(&mut app, 'o');
    press(&mut app, "op");
    assert!(screen(&mut app).contains("╭─ one ─"));
    press(&mut app, "p");
    assert_eq!(app.state(), Doing::Outline);
}

#[test]
fn a_name_from_elsewhere_has_a_line_and_no_box() {
    let (_repo, mut app) = explained();
    for (name, said) in [
        ("String", "No definition of String in this repository."),
        (
            "new();",
            "new is defined here, but no definition, file or folder is called String",
        ),
        ("gone()", "No definition of gone in this repository."),
    ] {
        let screen = right_click(&mut app, name);
        assert!(screen.contains(said), "{screen}");
        assert_eq!(app.state(), Doing::File);
    }
    let said = right_click(&mut app, "new());");
    assert!(said.contains("b/near.rs:6  fn in Near"), "{said}");
}

#[test]
fn a_long_definition_scrolls_and_wraps() {
    let repo = Fixture::new("sha256");
    let fields: String = (0..40).map(|n| format!("    f{n}: u8,\n")).collect();
    let long = "x".repeat(120);
    repo.write(
        "a/one.rs",
        &format!("fn one(_: Long) {{}}\nstruct Long {{\n{fields}    {long}: one::Long,\n    end: one,\n}}\n"),
    );
    repo.write("b/many.rs", &"fn many() {}\n".repeat(23));
    repo.commit("long");
    let mut app = checkout(&repo);
    press(&mut app, "nnn\n");
    let said = right_click(&mut app, "Long)");
    assert!(
        said.contains("for more") && said.contains("f0: u8") && !said.contains("end: one"),
        "{said}"
    );
    press(&mut app, "G");
    let said = screen(&mut app);
    assert!(
        said.contains("end: one") && !said.contains("f0: u8"),
        "{said}"
    );
    mouse(&mut app, MouseEventKind::ScrollUp, (10, 50));
    assert!(!screen(&mut app).contains("end: one"));
    // Choosing a link brings it on the screen, also where its line takes more rows.
    press(&mut app, "g\t");
    let said = screen(&mut app);
    assert!(
        said.contains("one::Long") && !said.contains("f0: u8"),
        "{said}"
    );
    click(&mut app, "one::Long");
    assert!(screen(&mut app).contains("╭─ one ─"));
    // Nothing is too small to draw.
    for (width, height) in [(1, 1), (9, 3), (12, 24)] {
        screen_of(&mut app, width, height);
    }

    let (code, said) = repo.cli(&["define", "many"]);
    assert_eq!((code, said.matches("fn many()").count()), (0, 23));
    repo.write("a/one.rs", "fn one() { many() }\n");
    repo.commit("many");
    let mut app = checkout(&repo);
    press(&mut app, "nnn\n");
    right_click(&mut app, "many()");
    press(&mut app, "G");
    let said = screen(&mut app);
    assert!(said.contains("many: 23 definitions"), "{said}");
    assert!(said.contains("and 3 more, which"), "{said}");
}

#[test]
fn a_definition_closes_when_a_file_it_led_through_changes() {
    for path in ["a/one.rs", "b/far.rs", "b/near.rs", "b/other.rs"] {
        let (repo, mut app) = explained();
        right_click(&mut app, "far(Near");
        click(&mut app, "Near,");
        assert!(screen(&mut app).contains("╭─ Near ─"));
        let text = fs::read_to_string(repo.root().join(path)).unwrap_or_default();
        repo.write(path, &format!("{text}// more\n"));
        repo.commit("edit");
        update(&repo, &mut app);
        let expected = match path {
            "b/other.rs" => Doing::Define,
            _ => Doing::Closed,
        };
        assert_eq!(app.state(), expected, "{path}");
    }
}

#[test]
fn tab_chooses_the_names_that_are_defined() {
    let repo = linked();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    click(&mut app, "Calls");
    let said = press_with_names(&mut app, KeyCode::Enter);
    assert!(said.contains("No definition of Calls"), "{said}");
    for _ in 0..3 {
        app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    }
    // Past `far` and the path, to `one`.
    let said = press_with_names(&mut app, KeyCode::Enter);
    assert!(said.contains("This is where one is defined"), "{said}");
}

#[test]
fn a_name_lists_where_it_is_used() {
    let repo = linked();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    press(&mut app, "u");
    assert!(screen(&mut app).contains("Choose a name first"));
    click(&mut app, "far();");
    let said = press_with_names(&mut app, KeyCode::Char('u'));
    for part in [
        "far: on 3 lines of 2 files",
        "a/one.rs:1  /// Calls [`far`]",
        "a/one.rs:3  far();",
        "b/deep/far.rs:3  fn  pub fn far() {}",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // It starts at the use the list was opened from.
    press(&mut app, "j\n");
    assert!(screen(&mut app).contains(" b/deep/far.rs "));
    press_with_names(&mut app, KeyCode::Backspace);
    // A key below the list does not reach the file.
    press(&mut app, "u");
    press(&mut app, "a");
    press(&mut app, "q");
    let said = screen(&mut app);
    assert!(
        said.contains(" a/one.rs ") && !said.contains("marked"),
        "{said}"
    );
}

#[test]
fn a_note_stays_with_its_line_until_it_is_deleted() {
    both(|repo| {
        repo.write("a/one.rs", "fn one() {\n    slow();\n}\n");
        repo.commit("slow");
        assert_eq!(repo.cli(&["notes"]), (0, "No notes.\n".to_owned()));
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, "nnn\n");
        screen(&mut app);
        press(&mut app, "jmqui\u{200b}cker?\n");
        let said = screen(&mut app);
        assert!(said.contains("✎ qui⟨U+200B⟩cker?"), "{said}");
        let printed = "a/one.rs:2\n  code: slow();\n  note: qui⟨U+200B⟩cker?\n\n";
        assert_eq!(repo.cli(&["notes"]), (0, printed.to_owned()));
        // It is nothing to commit.
        assert!(repo.repo().checkout().unwrap().uncommitted.is_empty());

        // It moves with its line, and says so when that is gone.
        repo.write("a/one.rs", "// New.\nfn one() {\n    slow();\n}\n");
        assert!(repo.cli(&["notes"]).1.starts_with("a/one.rs:3\n"));
        repo.write("a/one.rs", "// New.\nfn one() {\n    fast();\n}\n");
        let said = repo.cli(&["notes"]).1;
        assert!(said.starts_with("a/one.rs:2  (this line has changed since)\n"));
        repo.commit("fast");
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, "g");
        press(&mut app, "M");
        let said = screen(&mut app);
        assert!(
            said.contains("1 note:") && said.contains("a/one.rs:2"),
            "{said}"
        );
        press(&mut app, "\n");
        let said = screen(&mut app);
        assert!(said.contains("(the line has changed since)"), "{said}");

        press(&mut app, "Md");
        let said = screen(&mut app);
        assert!(!said.contains('✎') && said.contains("fast()"), "{said}");
        assert_eq!(repo.cli(&["notes"]), (0, "No notes.\n".to_owned()));
    });
}

#[test]
fn notes_that_cannot_be_read_are_not_overwritten() {
    let repo = Fixture::new("sha256");
    let file = repo.root().join(".git/countersign/notes.toml");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, "note = 1\n").unwrap();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    press(&mut app, "mlost?\n");
    let said = screen(&mut app);
    assert!(said.contains("invalid notes in"), "{said}");
    assert_eq!(fs::read_to_string(&file).unwrap(), "note = 1\n");
    assert_eq!(repo.cli(&["notes"]).0, 2);
}

#[test]
fn a_note_is_changed_or_emptied_where_it_is() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    press(&mut app, "mab\n");
    press(&mut app, "mc\n");
    assert!(repo.cli(&["notes"]).1.contains("note: abc\n"));
    press(&mut app, "m");
    for _ in 0..3 {
        app.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    }
    press(&mut app, "\n");
    assert_eq!(repo.cli(&["notes"]).1, "No notes.\n");
}

#[test]
fn the_editor_opens_what_is_checked_out() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn");
    assert_eq!(press(&mut app, "e"), Flow::Stay);
    assert!(screen(&mut app).contains("the review of another revision"));
    let mut app = checkout(&repo);
    press(&mut app, "g");
    assert_eq!(press(&mut app, "e"), Flow::Stay);
    press(&mut app, "nnnn");
    assert_eq!(press(&mut app, "e"), Flow::Edit);
    press(&mut app, "\n");
    assert_eq!(press(&mut app, "e"), Flow::Edit);
    fs::remove_file(repo.root().join("a/one.rs")).unwrap();
    assert_eq!(press(&mut app, "e"), Flow::Stay);
    assert!(screen(&mut app).contains("not in the checkout"));
}

#[test]
fn a_file_edited_in_the_review_is_read_again_at_the_same_line() {
    let repo = long();
    let mut app = checkout(&repo);
    press(&mut app, "\n");
    screen(&mut app);
    for _ in 0..90 {
        press(&mut app, "j");
    }
    let before = find(&screen(&mut app), "// line 91.");
    let text = fs::read_to_string(repo.root().join("a/f40.rs")).unwrap();
    repo.write("a/f40.rs", &text.replace("line 91.", "line 91, fixed."));
    let old = std::mem::replace(&mut app, checkout(&repo));
    app.resume(old);
    let said = screen(&mut app);
    assert!(said.contains(" a/f40.rs  not committed"), "{said}");
    assert_eq!(find(&said, "// line 91, fixed.").0, before.0, "{said}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_stray_path_that_is_not_utf8_does_not_stop_the_review() {
    use std::os::unix::ffi::OsStrExt;
    let repo = Fixture::new("sha256");
    let name = std::ffi::OsStr::from_bytes(b"a/\xff.rs");
    fs::write(repo.root().join(name), "").unwrap();
    assert_eq!(repo.repo().checkout().unwrap().uncommitted.len(), 1);
}

/// Run `countersign tier` in a folder of the repository, with an answer to its question.
fn tier(repo: &Fixture, folder: &str, args: &[&str], answer: &str) -> (i32, String) {
    asked(repo, folder, "tier", args, answer)
}

fn asked(
    repo: &Fixture,
    folder: &str,
    command: &str,
    args: &[&str],
    answer: &str,
) -> (i32, String) {
    let mut child = repo
        .program(&repo.root().join(folder))
        .arg(command)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end without a question, and then nobody reads this.
    let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
    let out = child.wait_with_output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

fn config_of(repo: &Fixture) -> String {
    fs::read_to_string(repo.root().join(CONFIG)).unwrap()
}

#[test]
fn a_tier_is_changed_from_the_command_line_and_needs_a_signature() {
    let repo = Fixture::audited("sha256");
    // Without a yes nothing is written, but the edit and what comes of it are shown.
    for answer in ["", "\n", "n\n"] {
        let (code, said) = tier(&repo, ".", &["b", "locked"], answer);
        assert_eq!(code, 1, "{said}");
        for part in [
            "-'b/' = 'open'",
            "+'b/' = \"locked\"",
            "  b/ (1 file)  open -> locked",
            "Nothing was written.",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert_eq!(config_of(&repo), FILES);
    }
    let (code, said) = tier(&repo, ".", &["b", "locked"], "y\n");
    assert_eq!(code, 0, "{said}");
    assert_eq!(
        config_of(&repo),
        FILES.replace("'b/' = 'open'", "'b/' = \"locked\"")
    );
    assert_eq!(repo.waiting(), [CONFIG, "b/other.rs"]);

    // The path is relative to where it is typed.
    let (code, said) = tier(&repo, "a", &["../b/other.rs", "warn", "--yes"], "");
    assert_eq!(code, 0, "{said}");
    assert_eq!(repo.waiting(), [CONFIG]);
    let written = config_of(&repo);
    let (code, said) = tier(&repo, "b", &["other.rs", "warn"], "");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("b/other.rs is warn already."), "{said}");
    assert_eq!(config_of(&repo), written);
}

#[test]
fn a_tier_that_cannot_be_set_exits_2_and_writes_nothing() {
    let repo = Fixture::new("sha256");
    let config = config_of(&repo);
    for (args, why) in [
        ([CONFIG, "warn"], "always locked"),
        (["nowhere", "warn"], "no file or folder `nowhere`"),
        (["../elsewhere", "warn"], "outside this repository"),
        (["a", "undecided"], "invalid value"),
    ] {
        let (code, said) = tier(&repo, ".", &[args[0], args[1], "--yes"], "");
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{why}: {said}");
        assert_eq!(config_of(&repo), config);
    }
}

#[test]
fn taking_a_removed_file_out_of_its_tier_says_so() {
    let repo = Fixture::audited("sha256");
    fs::remove_file(repo.root().join("a/one.rs")).unwrap();
    repo.commit("remove");
    let (_, said) = tier(&repo, ".", &["a/one.rs", "generated"], "n\n");
    assert!(said.contains("  a/one.rs  locked -> generated"), "{said}");
}

#[test]
fn a_removed_file_that_nobody_reviewed_is_shown_when_it_is_locked_again() {
    let repo = Fixture::audited("sha256");
    repo.write("a/two.rs", "");
    let (code, said) = tier(&repo, ".", &["a", "generated", "--yes"], "");
    assert_eq!(code, 0, "{said}");
    fs::remove_file(repo.root().join("a/one.rs")).unwrap();
    repo.commit("remove");
    // Nobody reviews it, so the report does not list it.
    assert!(repo.report().files.iter().all(|file| !file.gone));

    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    // From `b/`, the last, to a file in `a/`, and to that.
    press(&mut app, ".Gkhtl");
    let said = screen(&mut app);
    assert!(said.contains("a/one.rs  generated -> locked"), "{said}");

    let (code, said) = tier(&repo, ".", &["a", "locked", "--yes"], "");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("  a/one.rs  generated -> locked"), "{said}");
    assert!(repo.waiting().contains(&"a/one.rs".to_owned()));
}

#[test]
fn a_removed_file_gets_no_entry_that_locks_it() {
    let repo = Fixture::new("sha256");
    let config = FILES.replace("a/Cargo.toml", "b/other.rs");
    repo.write(CONFIG, &config);
    repo.sign_all("alice");
    fs::remove_file(repo.root().join("b/other.rs")).unwrap();
    repo.commit("remove");
    let (code, said) = tier(&repo, ".", &["b/other.rs", "locked", "--yes"], "");
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("no file is there"), "{said}");
    assert_eq!(config_of(&repo), config);
}

/// The review again after the config was written, as `run` does it.
fn configured(repo: &Fixture, app: App) -> App {
    let mut fresh = App::new(repo.repo(), repo.report(), "HEAD");
    fresh.resume(app);
    fresh
}

#[test]
fn the_tui_changes_a_tier_after_showing_the_edit() {
    let repo = Fixture::audited("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    // The arrows get to a folder that is open only when asked to.
    press(&mut app, ".G");
    assert!(screen(&mut app).contains("╮╭ b/"));
    press(&mut app, "t");
    let said = screen(&mut app);
    for part in [
        "Change the tier",
        "l  locked",
        "o  open",
        "never signed here",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert_eq!(press(&mut app, "l"), Flow::Stay);
    let said = screen(&mut app);
    for part in [
        "Set b/ to locked.",
        "+'b/' = \"locked\"",
        "b/ (1 file)  open -> locked",
        "This signs nothing",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // Enter and a stray click do not write it, and esc drops it.
    assert_eq!(press(&mut app, "\n"), Flow::Stay);
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), (0, 0));
    assert!(screen(&mut app).contains("Write this?"));
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!screen(&mut app).contains("Write this?"));
    assert_eq!(config_of(&repo), FILES);

    assert_eq!(press(&mut app, "tly"), Flow::Configured(CONFIG));
    assert_eq!(repo.waiting(), [CONFIG, "b/other.rs"]);
    let mut app = configured(&repo, app);
    let said = screen(&mut app);
    assert!(
        said.contains("● 2 to review") && said.contains("╮╭ b/"),
        "{said}"
    );
}

#[test]
fn the_tui_chooses_a_tier_with_the_arrows_or_a_click() {
    let repo = Fixture::audited("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    click(&mut app, "✓ one.rs");
    screen(&mut app);
    // It starts at the tier the file has.
    press(&mut app, "tj\n");
    assert!(screen(&mut app).contains("Set a/one.rs to warn."));
    press(&mut app, "q");
    click(&mut app, "t tier");
    click(&mut app, "g  generated");
    assert!(screen(&mut app).contains("Set a/one.rs to generated."));
    assert_eq!(press(&mut app, "y"), Flow::Configured(CONFIG));
    // The file is described now, although it was shown before.
    let mut app = configured(&repo, app);
    let said = screen(&mut app);
    assert!(said.contains("dependencies it pins instead"), "{said}");

    press(&mut app, "tg");
    assert!(screen(&mut app).contains("a/one.rs is generated already."));
    assert_eq!(press(&mut app, "y"), Flow::Stay);
    // Going back takes the entry out again.
    press(&mut app, "tl");
    assert!(screen(&mut app).contains("-\"a/one.rs\" = \"generated\""));
    assert_eq!(press(&mut app, "y"), Flow::Configured(CONFIG));
    assert_eq!(config_of(&repo), FILES);
}

fn list_of(repo: &Fixture) -> String {
    fs::read_to_string(repo.root().join(SIGNERS)).unwrap()
}

#[test]
fn the_list_of_signers_is_changed_from_the_command_line() {
    let repo = limited();
    let bob = repo.fingerprint("bob");
    let before = list_of(&repo);
    let (code, said) = repo.cli(&["signer"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.ends_with(&format!(
            "bob: two\n  {bob}  ecdsa-sha2-nistp384  until 2032-12-31\n"
        )),
        "{said}"
    );

    // Without a yes nothing is written.
    let limit = ["limit", "bob", "--everything"];
    let (code, said) = asked(&repo, ".", "signer", &limit, "n\n");
    assert_eq!(code, 1, "{said}");
    for part in ["Let bob sign for everything.", "-only = ['two']"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert_eq!(list_of(&repo), before);
    let (code, said) = asked(&repo, ".", "signer", &limit, "y\n");
    assert_eq!(code, 0, "{said}");
    assert!(!list_of(&repo).contains("only"));
    assert_eq!(repo.waiting(), [SIGNERS]);
    repo.write(SIGNERS, &before);

    // What makes no sense changes nothing, and is not a yes.
    for (args, why) in [
        (vec!["limit", "bob", "sea", "--yes"], "no area `sea`"),
        (vec!["drop", "alice", "--yes"], "nobody could change it"),
        (vec!["retire", "carol", "--yes"], "carol is not on the list"),
    ] {
        let (code, said) = asked(&repo, ".", "signer", &args, "");
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{said}");
    }
    assert_eq!(list_of(&repo), before);

    let args = ["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f", "carol"];
    run(repo.dir.path(), "ssh-keygen", &args);
    let key = repo.key("carol.pub");
    let add = [
        "add",
        "carol",
        key.to_str().unwrap(),
        "--only",
        "two",
        "--yes",
    ];
    let (code, said) = asked(&repo, ".", "signer", &add, "");
    assert_eq!(code, 0, "{said}");
    assert!(repo.cli(&["signer"]).1.contains("carol: two\n"));
    let (code, said) = asked(&repo, ".", "signer", &["drop", "carol", "--yes"], "");
    assert_eq!(code, 0, "{said}");
    assert_eq!(list_of(&repo), before);
}

#[test]
fn a_key_retired_from_the_command_line_keeps_its_audits() {
    let repo = shared();
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    let (code, said) = asked(&repo, ".", "signer", &["retire", "bob"], "y\n");
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("It signed 1 record, which counts on"),
        "{said}"
    );
    assert_eq!(repo.waiting(), [SIGNERS]);
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), [""; 0]);
    // The next change is checked against this one, so this one has to be kept.
    let (code, said) = asked(&repo, ".", "signer", &["drop", "bob", "--yes"], "");
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("Commit it first"), "{said}");
    repo.commit("retire bob");
    // Dropped, it approves nothing any more.
    let (code, said) = asked(&repo, ".", "signer", &["drop", "bob", "--yes"], "");
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("1 record approves nothing any more."),
        "{said}"
    );
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
}

#[test]
fn the_tui_changes_who_may_sign() {
    let repo = limited();
    let before = list_of(&repo);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "S");
    let said = screen(&mut app);
    for part in [
        "who may sign",
        "alice  signs for everything",
        "bob  signs only for two",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // An error leaves the list open.
    press(&mut app, "d");
    let said = screen_at(&mut app, 200);
    assert!(
        said.contains("nobody could change it") && said.contains("bob  signs"),
        "{said}"
    );
    // Down to bob, where an area that is not there can be typed again.
    press(&mut app, "jjlsea\n");
    let said = screen_at(&mut app, 200);
    assert!(said.contains("no area `sea`"), "{said}");
    press(&mut app, "l\n");
    let said = screen(&mut app);
    assert!(said.contains("Let bob sign for everything."), "{said}");
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(list_of(&repo), before);

    press(&mut app, "Sjjr");
    let said = screen(&mut app);
    assert!(
        said.contains("Retire SHA256:") && said.contains("Write this?"),
        "{said}"
    );
    assert_eq!(press(&mut app, "y"), Flow::Configured(SIGNERS));
    assert!(list_of(&repo).contains("retired = ["));
    let mut app = configured(&repo, app);
    assert!(screen(&mut app).contains("● 1 to review"));

    let alice = format!("Sadave {}\n", repo.public("alice"));
    press(&mut app, &alice);
    let said = screen_at(&mut app, 200);
    assert!(said.contains("is on the list twice"), "{said}");
}

/// The file that `git config` has under `name` in the clone.
fn set_key(repo: &Fixture, name: &str) -> Option<PathBuf> {
    let file = repo.repo().line(&["config", "--local", "--get", name]);
    file.ok().map(PathBuf::from)
}

/// Sign here with the key `name` from now on.
fn signs_with(repo: &Fixture, name: &str) {
    let key = repo.key(name);
    repo.git(&["config", "countersign.key", key.to_str().unwrap()]);
}

#[test]
fn a_key_is_rotated_in_one_step_from_the_command_line() {
    let repo = Fixture::audited("sha256");
    signs_with(&repo, "alice");
    // What alice signs on a branch is not there when the list is signed.
    repo.git(&["checkout", "-q", "-b", "lane"]);
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    repo.commit("audit");
    repo.git(&["checkout", "-q", "master"]);

    let before = list_of(&repo);
    let (code, said) = asked(&repo, ".", "signer", &["rotate", "../bob"], "n\n");
    assert_eq!(code, 1, "{said}");
    for part in [
        &format!("sign in place of {}", repo.fingerprint("alice")),
        "The old key signed 1 record, which counts on",
        "on a branch that is not merged here yet will not count",
        "Once the list is signed, the review here sets `git config countersign.key` to /",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // Bob's key signed something a moment ago, so it works.
    assert!(!said.contains("ever signed here"), "{said}");
    assert_eq!(list_of(&repo), before);
    assert_eq!(set_key(&repo, "countersign.nextKey"), None);

    let args = ["rotate", "../bob", "--until", "2030-01-31", "--yes"];
    let (code, said) = asked(&repo, ".", "signer", &args, "");
    assert_eq!(code, 0, "{said}");
    let (old, new) = (repo.public("alice"), repo.public("bob"));
    let list = list_of(&repo);
    assert!(list.contains(&format!("keys = [\"{new}\"]")), "{list}");
    assert!(list.contains(&format!("retired = [\"{old}\"]")), "{list}");
    assert!(list.contains("= 2030-01-31"), "{list}");

    // Nothing changes until the list is signed, and that is one signature by the old key.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(!app.switch_key(&mut None));
    assert_eq!(set_key(&repo, "countersign.key"), Some(repo.key("alice")));
    assert_eq!(repo.waiting(), [SIGNERS]);
    press(&mut app, "a");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    let mut fresh = App::new(repo.repo(), repo.report(), "HEAD");
    fresh.after_signing(app, 1);
    assert!(fresh.switch_key(&mut None));
    let said = screen_at(&mut fresh, 400);
    assert!(said.contains("Signed 1 file."), "{said}");
    assert!(said.contains("From now on you sign with /"), "{said}");
    let key = set_key(&repo, "countersign.key").unwrap();
    assert!(key.is_absolute());
    assert_eq!(Key::read(&key).unwrap().line(), new);
    assert_eq!(set_key(&repo, "countersign.nextKey"), None);
    assert!(!fresh.switch_key(&mut None));
    assert_eq!(repo.cli(&["check"]).0, 0);
    repo.commit("rotate");

    repo.git(&["merge", "-q", "-m", "merge", "lane"]);
    assert_eq!(repo.waiting(), ["a/one.rs"]);
    assert!(
        repo.cli(&["check"])
            .1
            .contains("is not one of its records that still count")
    );
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.cli(&["check"]).0, 0);
}

#[test]
fn a_key_is_rotated_only_for_one_that_works_and_in_place_of_the_one_that_signs() {
    let repo = Fixture::new("sha256");
    let refused = |args: &[&str], why: &str| {
        let before = list_of(&repo);
        let (code, said) = repo.cli(args);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{why}: {said}");
        assert_eq!(list_of(&repo), before);
        assert_eq!(set_key(&repo, "countersign.nextKey"), None);
    };
    let rotate = ["signer", "rotate", "../bob", "--yes"];
    refused(&rotate, "no signing key");
    signs_with(&repo, "alice");
    refused(&rotate, "nobody has signed .countersign/signers.toml yet");
    repo.sign_all("alice");
    repo.commit("audit");
    refused(
        &["signer", "rotate", "../alice.pub", "--yes"],
        "has the key that signs here now",
    );
    refused(
        &["--key", "../bob", "signer", "rotate", "../alice", "--yes"],
        "which is not the key of --key",
    );
    // Only the public half is there, and no agent.
    fs::rename(repo.key("bob"), repo.key("gone")).unwrap();
    refused(
        &["signer", "rotate", "../bob.pub", "--yes"],
        "cannot sign here, so nothing was written",
    );
    fs::rename(repo.key("gone"), repo.key("bob")).unwrap();
    signs_with(&repo, "bob");
    refused(
        &["signer", "rotate", "../alice", "--yes"],
        "is not on the list",
    );

    // With --key alone there is nothing in `git config` to go by.
    repo.git(&["config", "--unset", "countersign.key"]);
    let (code, said) = repo.cli(&["--key", "../alice", "signer", "rotate", "../bob", "--yes"]);
    assert_eq!(code, 0, "{said}");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert!(App::new(repo.repo(), repo.report(), "HEAD").switch_key(&mut None));
    assert!(set_key(&repo, "countersign.key").unwrap().ends_with("bob"));
}

#[test]
fn a_limited_key_is_rotated_once_somebody_else_signed_the_list() {
    let repo = limited();
    signs_with(&repo, "bob");
    assert!(make_carol(&repo, &["-t", "ecdsa", "-b", "384"]));
    // It may be on the list already, next to the old one.
    let (code, said) = repo.cli(&["signer", "add", "bob", "../carol", "--yes"]);
    assert_eq!(code, 0, "{said}");
    let (code, said) = repo.cli(&["signer", "rotate", "../carol", "--yes"]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("somebody without `only` has to sign it"),
        "{said}"
    );
    assert_eq!(list_of(&repo).matches(&repo.public("carol")).count(), 1);
    assert!(!App::new(repo.repo(), repo.report(), "HEAD").switch_key(&mut None));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    assert!(App::new(repo.repo(), repo.report(), "HEAD").switch_key(&mut None));
    assert!(
        set_key(&repo, "countersign.key")
            .unwrap()
            .ends_with("carol")
    );
}

#[test]
fn the_key_of_the_command_line_stays_unless_it_was_rotated() {
    let repo = limited();
    signs_with(&repo, "bob");
    assert!(make_carol(&repo, &["-t", "ecdsa", "-b", "384"]));
    let (code, said) = repo.cli(&["signer", "rotate", "../carol", "--yes"]);
    assert_eq!(code, 0, "{said}");

    // Alice signs the list here with --key, and it is not her key that was rotated.
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    let mut asked = Some(repo.key("alice"));
    assert!(!app.switch_key(&mut asked));
    assert_eq!(asked, Some(repo.key("alice")));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(app.switch_key(&mut asked));
    assert_eq!(asked, Some(repo.key("alice")));
    let now = set_key(&repo, "countersign.key").unwrap();
    assert!(now.ends_with("carol"));
    let said = screen_at(&mut app, 400);
    assert!(said.contains("here without --key."), "{said}");

    // The rotated key signs nothing any more, so --key must not go on naming it.
    for (name, stays) in [("bob", false), ("carol", true), ("none", true)] {
        signs_with(&repo, "bob");
        let next = repo.key("carol");
        repo.git(&["config", "countersign.nextKey", next.to_str().unwrap()]);
        let mut asked = Some(repo.key(name));
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        assert!(app.switch_key(&mut asked), "{name}");
        assert_eq!(asked, stays.then(|| repo.key(name)), "{name}");
    }
}

#[test]
fn a_next_key_that_cannot_be_read_is_said_in_red_and_changes_no_key() {
    let repo = Fixture::audited("sha256");
    signs_with(&repo, "alice");
    let (code, said) = repo.cli(&["signer", "rotate", "../bob", "--yes"]);
    assert_eq!(code, 0, "{said}");
    repo.sign("alice", Kind::Audit, &[SIGNERS]);

    let fails = |why: &str| {
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        let mut asked = Some(repo.key("alice"));
        assert!(!app.switch_key(&mut asked));
        assert_eq!(asked, Some(repo.key("alice")));
        let mut terminal = Terminal::new(TestBackend::new(400, 24)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let cells = terminal.backend().buffer().content().iter();
        let red = cells.filter(|cell| cell.fg == RED);
        let red: String = red.map(|cell| cell.symbol()).collect();
        for part in ["`git config countersign.nextKey` has the key", why] {
            assert!(red.contains(part), "{part}: {red}");
        }
        assert_eq!(set_key(&repo, "countersign.key"), Some(repo.key("alice")));
        assert!(set_key(&repo, "countersign.nextKey").is_some());
    };
    fs::rename(repo.key("bob"), repo.key("gone")).unwrap();
    fails("could not read");
    fs::write(repo.key("bob"), "no key").unwrap();
    fails("cannot sign here");

    // Once the file is back, the next review switches.
    fs::rename(repo.key("gone"), repo.key("bob")).unwrap();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    assert!(app.switch_key(&mut None));
    assert!(set_key(&repo, "countersign.key").unwrap().ends_with("bob"));
    assert_eq!(set_key(&repo, "countersign.nextKey"), None);
}

#[test]
fn the_tui_rotates_the_key_that_signs() {
    let repo = Fixture::audited("sha256");
    signs_with(&repo, "alice");
    let before = list_of(&repo);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "S");
    assert!(screen(&mut app).contains("R rotate yours"));
    press(&mut app, "R");
    assert!(screen(&mut app).contains("Rotate your key"));
    assert_eq!(press(&mut app, "\n"), Flow::Stay);
    assert!(screen(&mut app).contains("type the path of a key"));
    let home = std::env::home_dir().unwrap();
    assert_eq!(press(&mut app, "~/k\n"), Flow::Rotate(home.join("k")));

    // One that does not work can be typed again.
    let none = rotation(&repo.repo(), None, &repo.key("none"), None);
    app.rotate(none);
    let said = screen_at(&mut app, 200);
    assert!(said.contains("could not read"), "{said}");
    assert!(said.contains("File? ~/k"), "{said}");

    app.rotate(rotation(&repo.repo(), None, &repo.key("bob"), None));
    let said = screen(&mut app);
    for part in ["Write this?", "in place of SHA256:", "will not count"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert_eq!(list_of(&repo), before);
    assert_eq!(press(&mut app, "y"), Flow::Configured(SIGNERS));
    assert!(list_of(&repo).contains("retired = ["));

    let mut app = configured(&repo, app);
    press(&mut app, "na");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    let mut fresh = App::new(repo.repo(), repo.report(), "HEAD");
    fresh.after_signing(app, 1);
    assert!(fresh.switch_key(&mut None));
    assert_eq!(set_key(&repo, "countersign.key"), Some(repo.key("bob")));
}

#[test]
fn a_rotation_that_was_undone_changes_no_key() {
    let repo = Fixture::audited("sha256");
    signs_with(&repo, "alice");
    let before = list_of(&repo);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "SR");
    app.rotate(rotation(&repo.repo(), None, &repo.key("bob"), None));
    assert_eq!(press(&mut app, "y"), Flow::Configured(SIGNERS));
    let mut app = configured(&repo, app);
    app.key(KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL));
    assert_eq!(list_of(&repo), before);
    assert!(!App::new(repo.repo(), repo.report(), "HEAD").switch_key(&mut None));
    assert_eq!(set_key(&repo, "countersign.key"), Some(repo.key("alice")));
}

#[test]
fn an_edit_is_not_written_over_a_config_that_changed() {
    let repo = Fixture::audited("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    click(&mut app, "✓ one.rs");
    press(&mut app, "tg");
    let other = format!("{FILES}# by somebody else\n");
    repo.write(CONFIG, &other);
    assert_eq!(press(&mut app, "y"), Flow::Stay);
    assert!(screen(&mut app).contains("changed in the meantime"));
    assert_eq!(config_of(&repo), other);
}

#[test]
fn a_long_edit_can_be_read_to_its_end() {
    let repo = long();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "htg");
    let said = screen_of(&mut app, 100, 12);
    assert!(
        said.contains("for more") && !said.contains("locked -> generated"),
        "{said}"
    );
    press(&mut app, &" ".repeat(9));
    let said = screen_of(&mut app, 100, 12);
    assert!(said.contains("locked -> generated"), "{said}");
    assert!(said.contains("This signs nothing"), "{said}");
}

/// The ID of the record that `sign` added to those there were before.
fn signed_id(repo: &Fixture, sign: impl FnOnce()) -> String {
    let exists = repo.root().join(RECORDS).is_dir();
    let before = if exists { repo.records() } else { Vec::new() };
    sign();
    let mut records = repo.records().into_iter();
    let new = records
        .find(|path| !before.contains(path) && path.extension().is_some_and(|ext| ext == "toml"));
    let new = new.unwrap();
    new.file_stem().unwrap().to_str().unwrap().to_owned()
}

#[test]
fn diff_compares_the_last_audit_with_now_and_any_two_records() {
    both(|repo| {
        let sign = || repo.sign_all("alice");
        let first = signed_id(repo, sign);
        repo.commit("audit");
        let (code, said) = repo.cli(&["diff", "a/one.rs"]);
        assert_eq!(code, 0, "{said}");
        assert!(said.contains("Both are the same."), "{said}");

        repo.write("a/one.rs", "fn one() { second() }\n");
        repo.commit("edit");
        let (code, said) = repo.cli(&["diff", "a/one.rs"]);
        assert_eq!(code, 1, "{said}");
        for part in [
            &format!("by alice, record {first}: mode 100644") as &str,
            "\n@@ -1,1 +1,1 @@\n-fn one() {}\n+fn one() { second() }\n",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }

        let second = signed_id(repo, sign);
        repo.write("a/one.rs", "fn one() { third() }\n");
        repo.commit("edit again");
        let (_, said) = repo.cli(&["diff", "a/one.rs"]);
        assert!(
            said.contains("-fn one() { second() }\n+fn one() { third() }"),
            "{said}"
        );
        let (_, said) = repo.cli(&["diff", "a/one.rs", &first]);
        assert!(
            said.contains("-fn one() {}\n+fn one() { third() }"),
            "{said}"
        );
        let (code, said) = repo.cli(&["diff", "a/one.rs", &first, &second]);
        assert_eq!(code, 1, "{said}");
        assert!(
            said.contains("-fn one() {}\n+fn one() { second() }"),
            "{said}"
        );
        assert_eq!(repo.cli(&["diff", "a/one.rs", &first, &first]).0, 0);
    });
}

#[test]
fn diff_finds_records_that_are_gone_or_altered() {
    let (repo, first, second) = audited_twice();
    let from_first = "-fn one() { first() }\n+fn one() { second() }";
    delete(&repo, &first);
    for _ in 0..2 {
        // Not committed at first, and then it is.
        let (code, said) = repo.cli(&["diff", "a/one.rs", &first]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains(from_first), "{said}");
        let label = format!("by alice, record {first}, from the history");
        assert!(said.contains(&label), "{said}");
        repo.commit("tamper");
    }

    // Altered, and not valid any more.
    let [record, sig] = record_files(&repo, &second);
    let [good, good_sig] = [&record, &sig].map(|file| fs::read_to_string(file).unwrap());
    fs::write(&record, format!("{good}# more\n")).unwrap();
    repo.commit("alter");
    let (code, said) = repo.cli(&["diff", "a/one.rs", &first, &second]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains(from_first), "{said}");

    // Altered so that it is valid and names something else.
    let brought = commit_of(&repo, "HEAD~3");
    fs::write(&sig, good_sig).unwrap();
    let content = countersign_core::git::sha256(b"fn one() { third() }\n");
    repo.write("a/one.rs", "fn one() { third() }\n");
    repo.commit("edit");
    let blob = blob_of(&repo, "a/one.rs");
    let changed = good.lines().map(|line| match line.split(" = ").next() {
        Some("blob") => format!("blob = \"{blob}\"\n"),
        Some("sha256") => format!("sha256 = \"{content}\"\n"),
        _ => format!("{line}\n"),
    });
    repo.write_record("alice", &record, &changed.collect::<String>());
    repo.commit("alter again");
    assert_eq!(repo.cli(&["diff", "a/one.rs", &second]).0, 0);
    let named = format!("{}:{second}", &brought[..9]);
    let (code, said) = repo.cli(&["diff", "a/one.rs", &named]);
    assert_eq!(code, 1, "{said}");
    let from_second = "-fn one() { second() }\n+fn one() { third() }";
    assert!(said.contains(from_second), "{said}");

    // Without either, only the commit tells them apart.
    delete(&repo, &second);
    let (code, said) = repo.cli(&["diff", "a/one.rs", &second]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("as COMMIT:ID"), "{said}");
    let (code, said) = repo.cli(&["diff", "a/one.rs", &named]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains(from_second), "{said}");
}

fn commit_of(repo: &Fixture, rev: &str) -> String {
    let out = run(&repo.root(), "git", &["rev-parse", rev]).stdout;
    String::from_utf8(out).unwrap().trim().to_owned()
}

#[test]
fn diff_that_cannot_tell_exits_2() {
    let repo = Fixture::audited("sha1");
    for (args, why) in [
        (&["diff", "b/other.rs"][..], "no audit of b/other.rs counts"),
        (
            &["diff", "a/one.rs", "nothing"],
            "no record nothing about a/one.rs",
        ),
        (&["diff", "a/two.rs", "a/one.rs"], "no record a/one.rs"),
    ] {
        let (code, said) = repo.cli(args);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(why), "{said}");
    }
    let id = signed_id(&repo, || {
        repo.sign_as("alice", hours_ago(-1));
    });
    let (code, said) = repo.cli(&["diff", "a/one.rs", &id[..2]]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("more than one record"), "{said}");

    // The blob has other content here than what was signed.
    repo.collide("fn one() {}\n", "fn won() {}\n");
    let (code, said) = repo.cli(&["diff", "a/one.rs"]);
    assert_eq!(code, 2, "{said}");
    assert!(
        said.contains("cannot be shown to be what was signed"),
        "{said}"
    );
}

#[test]
fn diff_does_not_start_from_what_a_key_off_the_list_signed() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    let id = signed_id(&repo, || repo.sign("bob", Kind::Audit, &["a/one.rs"]));
    let (code, said) = repo.cli(&["diff", "a/one.rs"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("-fn one() {}\n+fn one() { evil() }"),
        "{said}"
    );
    let (_, said) = repo.cli(&["diff", "a/one.rs", &id]);
    assert!(
        said.contains(&format!("record {id}, does not count")),
        "{said}"
    );
}

#[test]
fn diff_spells_out_modes_removals_and_what_a_terminal_would_hide() {
    let repo = Fixture::audited("sha256");
    repo.git(&["update-index", "--chmod=+x", "a/one.rs"]);
    repo.git(&["commit", "-q", "-m", "mode"]);
    let (code, said) = repo.cli(&["diff", "a/one.rs"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("mode 100755\nThe content is the same."),
        "{said}"
    );

    repo.write("a/two.rs", "fn two() {}\n\u{202e}\n");
    repo.commit("hide");
    let (_, said) = repo.cli(&["diff", "a/two.rs"]);
    assert!(said.contains("+⟨U+202E⟩\n"), "{said}");

    repo.write("a/two.rs", "\0");
    repo.commit("binary");
    let (_, said) = repo.cli(&["diff", "a/two.rs"]);
    assert!(
        said.contains("Binary, 12 bytes before and 1 bytes after."),
        "{said}"
    );

    repo.git(&["rm", "-q", "a/two.rs"]);
    repo.commit("delete");
    let (code, said) = repo.cli(&["diff", "a/two.rs"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains(": no file\n"), "{said}");
    assert!(said.contains("\n-fn two() {}"), "{said}");

    // A control file is compared as the checkout has it.
    repo.write(CONFIG, &format!("{FILES}# more\n"));
    let (code, said) = repo.cli(&["diff", CONFIG]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("\n+# more\n"), "{said}");
}

/// The files of the record `id`.
fn record_files(repo: &Fixture, id: &str) -> [PathBuf; 2] {
    let folder = repo.root().join(RECORDS);
    [format!("{id}.toml"), format!("{id}.toml.sig")].map(|name| folder.join(name))
}

fn log(repo: &Fixture, code: i32, parts: &[&str]) -> String {
    let (found, said) = repo.cli(&["log"]);
    assert_eq!(found, code, "{said}");
    for part in parts {
        assert!(said.contains(part), "{part}: {said}");
    }
    said
}

/// Everything audited, and then `a/one.rs` twice more, in a commit each, with the IDs of the last two.
fn audited_twice() -> (Fixture, String, String) {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { first() }\n");
    repo.commit("first edit");
    let first = signed_id(&repo, || repo.sign_all("alice"));
    repo.commit("audit once more");
    repo.write("a/one.rs", "fn one() { second() }\n");
    repo.commit("edit");
    let second = signed_id(&repo, || repo.sign_all("alice"));
    repo.commit("audit again");
    (repo, first, second)
}

fn delete(repo: &Fixture, id: &str) {
    for file in record_files(repo, id) {
        fs::remove_file(file).unwrap();
    }
}

#[test]
fn log_says_who_audited_what_and_when() {
    both(|repo| {
        log(repo, 0, &["No record is about anything."]);
        let id = signed_id(repo, || repo.sign_all("alice"));
        // What is signed counts before it is committed.
        log(repo, 0, &["the checkout, not committed", &id]);
        repo.commit("audit\u{202e} of all");
        repo.write("b/other.rs", "fn other() { again() }\n");
        repo.commit("not about audits");
        repo.sign("alice", Kind::Withdraw, &["a/one.rs"]);
        repo.commit("take it back");
        let said = log(
            repo,
            0,
            &[
                "audit⟨U+202E⟩ of all",
                &format!("by alice, record {id}"),
                "│    a/one.rs",
                "withdrawn 20",
                "why: urgent",
                "changed .countersign/config.toml",
                "the history is whole.",
            ],
        );
        assert!(!said.contains("not about audits"), "{said}");
        let (newer, older) = (said.find("withdrawn 20"), said.find("audited 20"));
        assert!(newer.unwrap() < older.unwrap(), "{said}");
    });
}

#[test]
fn log_of_a_path_leaves_out_what_is_about_others() {
    let (repo, first, second) = audited_twice();
    let (code, said) = repo.cli(&["log", "a/two.rs"]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains(&first) && !said.contains(&second), "{said}");
    assert!(
        said.contains("a/two.rs") && !said.contains("a/one.rs"),
        "{said}"
    );
    assert!(said.contains("and 4 files elsewhere"), "{said}");
    let (_, said) = repo.cli(&["log", "a"]);
    assert!(said.contains(&second), "{said}");
    let (code, said) = repo.cli(&["log", "b"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("No record is about b."), "{said}");

    // What is wrong is shown for any path, and fails for any path.
    delete(&repo, &second);
    repo.commit("tamper");
    let (code, said) = repo.cli(&["log", "b"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains(&format!("! deleted record {second}")),
        "{said}"
    );
}

#[test]
fn log_draws_forks_and_merges() {
    let repo = Fixture::audited("sha256");
    repo.git(&["switch", "-q", "-c", "side"]);
    repo.write("a/one.rs", "fn one() { side() }\n");
    repo.commit("edit one");
    repo.sign_all("alice");
    repo.commit("audit one");
    repo.git(&["switch", "-q", "master"]);
    repo.write("a/two.rs", "fn two() { main() }\n");
    repo.commit("edit two");
    repo.sign_all("alice");
    repo.commit("audit two");
    repo.git(&["merge", "-q", "--no-edit", "side"]);
    let said = log(&repo, 0, &["├─╮", "├─╯", "Merge branch 'side'"]);
    assert_eq!(said.matches('●').count(), 5, "{said}");
}

#[test]
fn a_deleted_record_is_shown_until_it_is_restored() {
    let (repo, first, second) = audited_twice();
    delete(&repo, &first);
    // Not committed yet, and shown already.
    log(&repo, 1, &["not committed", "! deleted record"]);
    repo.commit("tamper");
    // `check` cannot miss it for the file, whose second audit is still there.
    assert!(!repo.waiting().contains(&"a/one.rs".to_owned()));
    let gone = format!("! deleted record {first}, audited");
    log(&repo, 1, &[&gone, "not repaired", "1 of 1 problems"]);

    repo.git(&["checkout", "-q", "HEAD^", "--", RECORDS]);
    repo.commit("restore");
    let said = log(
        &repo,
        0,
        &[
            &gone,
            "repaired: it is back",
            &format!("restored record {first}"),
        ],
    );
    assert!(
        said.contains("1 problem in the history, and it is repaired."),
        "{said}"
    );
    assert!(said.contains(&second), "{said}");
}

#[test]
fn a_deleted_record_is_repaired_by_auditing_everything_it_named_again() {
    let (repo, _, second) = audited_twice();
    delete(&repo, &second);
    repo.commit("tamper");
    log(&repo, 1, &["not repaired"]);
    repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    log(&repo, 1, &["not repaired"]);
    repo.sign("alice", Kind::Audit, &["a/two.rs"]);
    log(&repo, 1, &["not repaired"]);
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    // Before it is committed too.
    log(
        &repo,
        0,
        &[&format!("! deleted record {second}"), "was audited again"],
    );
    repo.commit("audit again");
    log(&repo, 0, &["1 problem in the history, and it is repaired."]);

    // Now all the others too. One of the five files that they name is not enough.
    for path in repo.records() {
        fs::remove_file(path).unwrap();
    }
    repo.commit("tamper more");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    log(&repo, 1, &["not repaired"]);
    repo.sign(
        "alice",
        Kind::Audit,
        &[CONFIG, SIGNERS, "a/Cargo.toml", "a/one.rs", "a/two.rs"],
    );
    log(&repo, 0, &["problems in the history, all repaired."]);
}

#[test]
fn a_deleted_withdrawal_needs_an_audit_of_what_it_withdrew() {
    // Bob was never on the list, and what he withdrew stays withdrawn all the same.
    for key in ["alice", "bob"] {
        let repo = Fixture::audited("sha256");
        let id = signed_id(&repo, || repo.sign(key, Kind::Withdraw, &["a/one.rs"]));
        repo.commit("withdraw");
        assert_eq!(repo.cli(&["check"]).0, 1);
        delete(&repo, &id);
        repo.commit("tamper");
        assert_eq!(repo.cli(&["check"]).0, 0);
        let gone = format!("! deleted record {id}, withdrawn");
        let open = [
            &gone as &str,
            "not repaired: bring it back, or audit exactly",
        ];
        log(&repo, 1, &open);

        // An audit of the fix, or of the same content under another mode, says nothing about it.
        repo.write("a/one.rs", "fn one() { fixed() }\n");
        repo.commit("fix");
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        repo.commit("audit the fix");
        log(&repo, 1, &open);
        repo.write("a/one.rs", "fn one() {}\n");
        repo.git(&["add", "-A"]);
        repo.git(&["update-index", "--chmod=+x", "a/one.rs"]);
        repo.git(&["commit", "-q", "-m", "mode"]);
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        log(&repo, 1, &open);

        repo.git(&["update-index", "--chmod=-x", "a/one.rs"]);
        repo.git(&["commit", "-q", "-m", "revert"]);
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        log(&repo, 0, &[&gone, "was audited again"]);

        // Or it comes back.
        repo.git(&["checkout", "-q", "HEAD~5", "--", RECORDS]);
        log(&repo, 0, &[&gone, "it is back as it was"]);
    }
}

#[test]
fn a_deleted_removal_needs_an_audit_of_a_removal() {
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("remove");
    let id = signed_id(&repo, || repo.sign("alice", Kind::Audit, &["a/one.rs"]));
    repo.commit("audit the removal");
    delete(&repo, &id);
    repo.commit("tamper");
    let gone = format!("! deleted record {id}, audited");
    let open = [
        &gone as &str,
        "not repaired: bring it back, or audit the removal again",
    ];
    log(&repo, 1, &open);

    repo.write("a/one.rs", "fn one() { other() }\n");
    repo.commit("another file");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    repo.commit("audit it");
    log(&repo, 1, &open);
    // What was there before the removal passes again.
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("bring it back");
    assert_eq!(repo.cli(&["check"]).0, 0);
    log(&repo, 1, &open);

    repo.git(&["rm", "-q", "a/one.rs"]);
    repo.commit("remove again");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    log(&repo, 0, &[&gone, "was audited again"]);
}

#[test]
fn an_audit_from_before_the_deletion_repairs_nothing() {
    let (repo, first, _) = audited_twice();
    repo.sign(
        "alice",
        Kind::Audit,
        &[CONFIG, SIGNERS, "a/Cargo.toml", "a/one.rs", "a/two.rs"],
    );
    repo.commit("audit all again");
    delete(&repo, &first);
    repo.commit("tamper");
    assert_eq!(repo.cli(&["check"]).0, 0);
    log(&repo, 1, &["not repaired"]);
}

#[test]
fn an_altered_record_is_shown_until_it_is_put_right() {
    for signature in [false, true] {
        let (repo, first, second) = audited_twice();
        let [record, sig] = record_files(&repo, &second);
        if signature {
            fs::copy(&record_files(&repo, &first)[1], sig).unwrap();
        } else {
            let text = fs::read_to_string(&record).unwrap();
            fs::write(&record, text.replacen('2', "3", 9)).unwrap();
        }
        repo.commit("tamper");
        let altered = format!("! altered record {second}, audited");
        let said = log(&repo, 1, &[&altered, "missing or invalid signature"]);
        assert!(said.contains("2 of 2 problems"), "{said}");

        // Taking the broken one out is only half of it.
        delete(&repo, &second);
        repo.commit("delete");
        log(
            &repo,
            1,
            &[&altered, "repaired: it is gone", "1 of 2 problems"],
        );
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
        repo.commit("audit again");
        log(&repo, 0, &[&altered, "was audited again"]);
    }
}

#[test]
fn a_record_altered_and_signed_by_another_key_is_shown() {
    let (repo, _, second) = audited_twice();
    let [record, _] = record_files(&repo, &second);
    let text = fs::read_to_string(&record).unwrap();
    repo.write_record("bob", &record, &text);
    repo.commit("tamper");
    log(
        &repo,
        1,
        &[
            &format!("! altered record {second}, audited"),
            "who was not on the list",
            "2 of 2 problems",
        ],
    );
    repo.git(&["checkout", "-q", "HEAD^", "--", RECORDS]);
    log(&repo, 0, &["2 problems in the history, all repaired."]);
}

#[test]
fn a_record_without_a_valid_signature_is_shown_until_it_is_gone() {
    let repo = Fixture::audited("sha256");
    repo.write(&format!("{RECORDS}/x\u{202e}.toml"), "nonsense");
    repo.commit("add");
    let broken = "! record x⟨U+202E⟩: missing or invalid signature";
    log(&repo, 1, &[broken, "not repaired"]);
    repo.git(&["revert", "--no-edit", "HEAD"]);
    log(&repo, 0, &[broken, "it is gone", "it could not approve"]);
}

#[test]
fn a_record_by_a_key_off_the_list_is_shown_until_it_is_settled() {
    for how in ["delete", "audit", "allow"] {
        let repo = Fixture::audited("sha256");
        let id = signed_id(&repo, || repo.sign("bob", Kind::Audit, &["a/one.rs"]));
        repo.commit("bob's own");
        let refused = format!("who was not on the list, record {id}");
        // Nothing waits, because alice audited the same.
        assert_eq!(repo.cli(&["check"]).0, 0);
        log(&repo, 1, &[&refused, "not repaired"]);
        // Bob cannot vouch for himself.
        repo.sign("bob", Kind::Audit, &["a/one.rs"]);
        log(&repo, 1, &[&refused, "2 of 2 problems"]);
        match how {
            "delete" => {
                for path in repo.records() {
                    fs::remove_file(path).unwrap();
                }
                repo.git(&["checkout", "-q", "HEAD^", "--", RECORDS]);
                repo.commit("delete");
                log(&repo, 0, &[&refused, "it is gone", "it could not approve"]);
            }
            "audit" => {
                repo.sign("alice", Kind::Audit, &["a/one.rs"]);
                repo.commit("audit again");
                log(&repo, 0, &[&refused, "was audited again"]);
            }
            _ => {
                repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
                repo.sign("alice", Kind::Audit, &[SIGNERS]);
                repo.commit("allow bob");
                log(&repo, 0, &[&refused, "this key may sign now"]);
            }
        }
    }
}

#[test]
fn a_dropped_key_is_no_problem_for_what_it_signed_before() {
    let repo = shared();
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    repo.commit("bob audits");
    drop_bob(&repo);
    repo.commit("drop bob");
    log(&repo, 0, &["by bob", "the history is whole."]);
    // Taking away what he signed is one, and so is what he signs from now on.
    let id = signed_id(&repo, || repo.sign("bob", Kind::Audit, &["a/two.rs"]));
    repo.commit("bob again");
    log(
        &repo,
        1,
        &[&format!("who was not on the list, record {id}")],
    );
}

#[test]
fn whoever_brings_a_dropped_key_back_cannot_repair_that() {
    let (repo, both) = bob_dropped();
    log(&repo, 0, &["the history is whole."]);
    // Without alice's record, bob is on the last list that anyone signed.
    repo.git(&["checkout", "-q", "HEAD^", "--", SIGNERS]);
    repo.git(&["rm", "-r", "-q", RECORDS]);
    repo.git(&["checkout", "-q", "HEAD^", "--", RECORDS]);
    repo.commit("tamper");
    assert_eq!(blob_of(&repo, SIGNERS), both);
    check_shows(&repo, 1, "A CHANGE OF WHO MAY SIGN IS MISSING");
    log(&repo, 1, &["! deleted record", "not repaired"]);
    repo.sign("bob", Kind::Audit, &[SIGNERS]);
    repo.commit("bob covers it up");
    check_shows(&repo, 1, "A CHANGE OF WHO MAY SIGN IS MISSING");
    log(&repo, 1, &["! deleted record", "not repaired"]);
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    log(&repo, 0, &["! deleted record", "was audited again"]);
}

#[test]
fn a_merge_cannot_hide_a_record_it_drops() {
    let (repo, _, second) = audited_twice();
    repo.git(&["switch", "-q", "-c", "side", "HEAD^"]);
    repo.write("b/other.rs", "fn other() { side() }\n");
    repo.commit("side");
    // The merge keeps the side that never had the record.
    repo.git(&["merge", "-q", "-s", "ours", "--no-edit", "master"]);
    let said = log(
        &repo,
        1,
        &["Merge branch", &format!("! deleted record {second}")],
    );
    assert_eq!(said.matches("! deleted").count(), 1, "{said}");
}

#[test]
fn a_loss_on_a_branch_is_shown_once_after_a_merge() {
    let (repo, _, second) = audited_twice();
    repo.git(&["switch", "-q", "-c", "side"]);
    delete(&repo, &second);
    repo.commit("tamper");
    repo.git(&["switch", "-q", "master"]);
    repo.write("b/other.rs", "fn other() { main() }\n");
    repo.commit("main");
    log(&repo, 0, &["the history is whole."]);
    repo.git(&["merge", "-q", "--no-edit", "side"]);
    let said = log(&repo, 1, &[&format!("! deleted record {second}")]);
    assert_eq!(said.matches("! deleted").count(), 1, "{said}");
}

#[test]
fn log_that_cannot_tell_exits_2() {
    let (repo, both) = bob_dropped();
    // The rest is shown, but not who may sign.
    sign_signers(&repo, "bob", &both, &repo.signer("bob"), hours_ago(1));
    log(&repo, 2, &["audited 20", "cannot tell who may sign"]);

    let (repo, first, _) = audited_twice();
    let from = format!("file://{}", repo.root().display());
    let args = ["clone", "-q", "--depth=1", &from, "shallow"];
    run(repo.dir.path(), "git", &args);
    let out = repo
        .program(&repo.dir.path().join("shallow"))
        .arg("log")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("shallow"));

    // A replacement in this clone changes nothing.
    delete(&repo, &first);
    repo.commit("tamper");
    repo.git(&["replace", "HEAD", "HEAD^"]);
    log(&repo, 1, &["! deleted record"]);
    repo.git(&["replace", "-d", "HEAD"]);

    // A tree that is not here.
    let object = run(&repo.root(), "git", &["rev-parse", "HEAD~2^{tree}"]).stdout;
    let object = String::from_utf8(object).unwrap();
    let (folder, file) = object.trim().split_at(2);
    fs::remove_file(repo.root().join(".git/objects").join(folder).join(file)).unwrap();
    log(&repo, 2, &[]);

    let empty = tempfile::tempdir().unwrap();
    run(empty.path(), "git", &["init", "-q"]);
    let out = Command::new(env!("CARGO_BIN_EXE_countersign"))
        .current_dir(empty.path())
        .arg("log")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn log_never_makes_check_pass() {
    // Everything ever signed is in the history, and nothing of it is in the checkout.
    let repo = Fixture::audited("sha256");
    repo.git(&["rm", "-r", "-q", RECORDS]);
    repo.commit("tamper");
    log(&repo, 1, &["! deleted record"]);
    assert_eq!(repo.cli(&["check"]).0, 1);
    assert_eq!(repo.waiting(), [CONFIG, SIGNERS, "a/one.rs", "a/two.rs"]);
}

#[test]
fn the_tui_shows_the_history_and_compares_versions() {
    let (repo, first, second) = audited_twice();
    repo.write("a/one.rs", "fn one() { third() }\n");
    repo.commit("edit again");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    // It starts at a/one.rs, the only file waiting.
    press(&mut app, "H");
    let said = screen(&mut app);
    for part in [
        "history of a/one.rs",
        &format!("by alice, record {first}"),
        &format!("by alice, record {second}"),
        "and 4 files elsewhere",
        "the history is whole.",
        "enter to compare with now",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("a/two.rs"), "{said}");

    // The newest version is chosen, and compared with now.
    press(&mut app, "\n");
    let said = screen(&mut app);
    for part in [&second as &str, "second()", "third()", "→ now, in"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let esc = |app: &mut App| app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    esc(&mut app);

    // From the first version to the second. Rows that are no version are not compared.
    press(&mut app, "jjj");
    press(&mut app, "v");
    let said = screen(&mut app);
    assert!(said.contains("compare from here"), "{said}");
    press(&mut app, "kkk\n");
    let said = screen(&mut app);
    for part in ["first()", "second()", &first, &second] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("third()"), "{said}");
    esc(&mut app);
    press(&mut app, "g\n");
    let said = screen(&mut app);
    assert!(said.contains("Choose a file below a record."), "{said}");

    app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    let said = screen_of(&mut app, 110, 40);
    assert!(said.contains("history of everything"), "{said}");
    assert!(said.contains("a/two.rs"), "{said}");
    press(&mut app, "n");
    let said = screen(&mut app);
    assert!(
        said.contains("Nothing after this is left to repair."),
        "{said}"
    );
    // One esc for the version to start from, one for the history.
    esc(&mut app);
    esc(&mut app);
    assert!(screen(&mut app).contains(" files "));
}

#[test]
fn the_tui_audits_again_what_the_history_lacks() {
    let (repo, first, _) = audited_twice();
    delete(&repo, &first);
    repo.commit("tamper");
    log(&repo, 1, &["not repaired"]);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, ".");
    while !screen(&mut app).contains("fn one() { second() }") {
        press(&mut app, "j");
    }
    press(&mut app, "a");
    let said = screen(&mut app);
    assert!(said.contains("already audited"), "{said}");

    press(&mut app, "HG");
    press(&mut app, "N");
    let said = screen(&mut app);
    assert!(
        said.contains(&format!("! deleted record {first}")),
        "{said}"
    );
    assert!(
        said.contains("1 of 1 problems in the history not repaired"),
        "{said}"
    );
    press(&mut app, "q");
    assert!(screen(&mut app).contains("audit again"));
    press(&mut app, "a");
    assert_eq!(press(&mut app, "s"), Flow::Sign);
    // It is still missing after another file changed, so the mark stays.
    repo.write("b/other.rs", "");
    repo.commit("other");
    update(&repo, &mut app);
    assert!(screen(&mut app).contains("sign 1 marked"));
    // Nor does a mark that was undone lose its way back.
    ctrl(&mut app, 'z');
    repo.write("b/other.rs", "// again\n");
    repo.commit("other");
    update(&repo, &mut app);
    assert!(step(&mut app, 'y').contains("Redid: mark a/one.rs as audited."));
    let bodies = app.bodies();
    record::sign(&repo.repo(), &repo.key("alice"), &bodies[0], |_| true).unwrap();
    log(&repo, 0, &["was audited again"]);
    // Nothing is marked once it is signed.
    let mut fresh = App::new(repo.repo(), repo.report(), "HEAD");
    fresh.resume(app);
    assert!(!screen(&mut fresh).contains("sign 1 marked"));
}

#[test]
fn the_tui_audits_again_only_what_repairs_a_lost_withdrawal() {
    let repo = Fixture::audited("sha256");
    let id = signed_id(&repo, || repo.sign("alice", Kind::Withdraw, &["a/one.rs"]));
    repo.commit("withdraw");
    delete(&repo, &id);
    repo.write("a/one.rs", "fn one() { fixed() }\n");
    repo.commit("tamper and fix");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    repo.commit("audit the fix");
    let offered = |text: &str| {
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        press(&mut app, ".");
        while !screen(&mut app).contains(text) {
            press(&mut app, "j");
        }
        press(&mut app, "Hq");
        screen(&mut app).contains("audit again")
    };
    assert!(!offered("fn one() { fixed() }"));
    repo.write("a/one.rs", "fn one() {}\n");
    repo.commit("revert");
    assert!(offered("fn one() {}"));
}

#[test]
fn the_tui_wraps_the_history_and_spells_out_what_a_terminal_would_hide() {
    let repo = Fixture::new("sha256");
    let path = format!("a/{}\u{202e}end.rs", "long".repeat(30));
    repo.write(&path, "\n");
    repo.commit(&format!(
        "a subject {}\u{202e}",
        "with many words ".repeat(9)
    ));
    repo.sign_all("alice");
    repo.commit("audit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "H");
    app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    let said = screen_of(&mut app, 60, 60);
    assert!(said.contains("⟨U+202E⟩end.rs"), "{said}");
    assert!(!said.contains('\u{202e}'), "{said}");
}

#[test]
fn the_mouse_opens_a_version_in_the_history() {
    let (repo, _, _) = audited_twice();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "H");
    app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    screen(&mut app);
    click(&mut app, "a/two.rs");
    click(&mut app, "a/two.rs");
    let said = screen(&mut app);
    assert!(said.contains("Both are the same."), "{said}");
}

/// The next of all states, and the next of all actions, with one that the fixture of `doing` has something
/// for where that matters. A new one has to be added here to compile.
fn next_state(state: Doing) -> Option<Doing> {
    Some(match state {
        Doing::Tree => Doing::File,
        Doing::File => Doing::Outline,
        Doing::Outline => Doing::Help,
        Doing::Help => Doing::Version,
        Doing::Version => Doing::Reason,
        Doing::Reason => Doing::Pick,
        Doing::Pick => Doing::Define,
        Doing::Define => Doing::Note,
        Doing::Note => Doing::Tier,
        Doing::Tier => Doing::Confirm,
        Doing::Confirm => Doing::Signers,
        Doing::Signers => Doing::Keep,
        Doing::Keep => Doing::Ask,
        Doing::Ask => Doing::Trust,
        Doing::Trust => Doing::Versions,
        Doing::Versions => Doing::Search,
        Doing::Search => Doing::History,
        Doing::History => Doing::Difference,
        Doing::Difference => Doing::Leave,
        Doing::Leave => Doing::Closed,
        Doing::Closed => return None,
    })
}

fn next_action(action: Action) -> Option<Action> {
    Some(match action {
        Action::Stop => Action::Quit,
        Action::Quit => Action::Close,
        Action::Close => Action::Accept,
        Action::Accept => Action::Yes,
        Action::Yes => Action::Type('o'),
        Action::Type(_) => Action::Erase,
        Action::Erase => Action::Move(1),
        Action::Move(_) => Action::Scroll(1),
        Action::Scroll(_) => Action::Choose(0),
        Action::Choose(_) => Action::Open,
        Action::Open => Action::Into,
        Action::Into => Action::Out,
        Action::Out => Action::OpenAll,
        Action::OpenAll => Action::CloseAll,
        Action::CloseAll => Action::Select(0),
        Action::Select(_) => Action::ScrollTree(1),
        Action::ScrollTree(_) => Action::Every,
        Action::Every => Action::Seek { forward: true },
        Action::Seek { .. } => Action::Follow,
        Action::Follow => Action::Point { row: 0, column: 0 },
        Action::Point { .. } => Action::Name { forward: true },
        Action::Name { .. } => Action::Change { forward: true },
        Action::Change { .. } => Action::Line(0),
        Action::Line(_) => Action::Uses,
        Action::Uses => Action::Define,
        Action::Define => Action::DefineAt { row: 0, column: 0 },
        Action::DefineAt { .. } => Action::Outline,
        Action::Outline => Action::MoveOutline(1),
        Action::MoveOutline(_) => Action::Fold,
        Action::Fold => Action::Note,
        Action::Note => Action::Aside,
        Action::Aside => Action::ScrollAside(1),
        Action::ScrollAside(_) => Action::Swap,
        Action::Swap => Action::Back,
        Action::Back => Action::Whole,
        Action::Whole => Action::Split,
        Action::Split => Action::Search,
        Action::Search => Action::Audit,
        Action::Audit => Action::Waive,
        Action::Waive => Action::Withdraw,
        Action::Withdraw => Action::Undo,
        Action::Undo => Action::Redo,
        Action::Redo => Action::Sign,
        Action::Sign => Action::Tier { all: false },
        Action::Tier { .. } => Action::Versions,
        Action::Versions => Action::History,
        Action::History => Action::Signers,
        Action::Signers => Action::Trust,
        Action::Trust => Action::Notes,
        Action::Notes => Action::Help,
        Action::Help => Action::Version,
        Action::Version => Action::Reload,
        Action::Reload => Action::Edit,
        Action::Edit => Action::Set(Tier::Warn),
        Action::Set(_) => Action::Delete,
        Action::Delete => Action::Add,
        Action::Add => Action::Limit,
        Action::Limit => Action::Until,
        Action::Until => Action::Retire,
        Action::Retire => Action::Drop,
        Action::Drop => Action::Rotate,
        Action::Rotate => Action::Keep,
        Action::Keep => Action::Toggle,
        Action::Toggle => Action::InCommit,
        Action::InCommit => Action::All,
        Action::All => Action::From,
        Action::From => return None,
    })
}

/// Every file is audited, and `a/one.rs` changed since. The signers are not trusted on this computer.
fn changed_one() -> Fixture {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { changed() }\nfn more() {}\n");
    repo.commit("edit");
    repo
}

/// The review of `a/one.rs` in a state, as somebody gets there.
fn doing(repo: &Fixture, state: Doing) -> App {
    // What an action before this one may have written.
    let _ = fs::remove_dir_all(repo.root().join(".git/countersign"));
    let _ = fs::remove_dir_all(repo.state());
    repo.write(CONFIG, FILES);
    if state == Doing::Keep {
        let alice = repo.signer("alice").replace("keys", "retired");
        repo.write(SIGNERS, &(alice + &repo.signer("bob")));
        repo.commit("retire alice");
    }
    let mut app = match state {
        Doing::Trust => remembering(repo),
        _ => checkout(repo),
    };
    screen(&mut app);
    // The first line is what was taken out, which takes no note.
    let keys = match state {
        Doing::Tree | Doing::Trust => "",
        Doing::File | Doing::Define => "lj",
        Doing::Outline => "ljo",
        Doing::Help => "?",
        Doing::Version => "V",
        Doing::Reason => "wurgent",
        Doing::Pick => "ljmfix\nM",
        Doing::Note => "ljmfix",
        Doing::Tier => "t",
        Doing::Confirm => "tw",
        Doing::Signers => "S",
        Doing::Keep => "Sc",
        Doing::Ask => "Sadave",
        Doing::Versions => "b",
        Doing::Search => "l/more",
        Doing::History => "H",
        Doing::Difference => "H\n",
        Doing::Leave => "aq",
        Doing::Closed => "w",
    };
    press(&mut app, keys);
    if state == Doing::Define {
        click(&mut app, "one() { ");
        press_with_names(&mut app, KeyCode::Char('p'));
    }
    if state == Doing::Closed {
        let text = fs::read_to_string(repo.root().join("a/one.rs")).unwrap();
        repo.write("a/one.rs", &(text + "// more\n"));
        repo.commit("edit");
        update(repo, &mut app);
    }
    assert_eq!(app.state(), state, "{}", screen(&mut app));
    app
}

/// What an action leads to in a state of `doing`. `None` when it means nothing there.
fn leads_to(state: Doing, action: Action) -> Option<(Doing, Flow)> {
    use Doing::*;
    let stays = Some((state, Flow::Stay));
    let to = |state| Some((state, Flow::Stay));
    if action == Action::Stop {
        return Some((state, Flow::Quit));
    }
    match (state, action) {
        (Tree, Action::Open | Action::Into | Action::Point { .. }) => to(File),
        (
            Tree,
            Action::Out
            | Action::OpenAll
            | Action::CloseAll
            | Action::Select(_)
            | Action::ScrollTree(_)
            | Action::DefineAt { .. },
        ) => stays,
        (File, Action::Close) => to(Tree),
        (Outline, Action::Close | Action::Accept | Action::Seek { .. }) => to(File),
        (File | Outline, Action::Choose(_)) => to(File),
        (File | Outline, Action::Outline | Action::MoveOutline(_)) => to(Outline),
        (File | Outline, Action::Note) => to(Note),
        (
            File | Outline,
            Action::Follow
            | Action::Point { .. }
            | Action::Name { .. }
            | Action::Uses
            | Action::Define
            | Action::DefineAt { .. }
            | Action::Fold
            | Action::Aside
            | Action::ScrollAside(_),
        ) => stays,
        (Tree | File | Outline, action) => match action {
            Action::Quit => Some((state, Flow::Quit)),
            Action::Reload => Some((state, Flow::Reload)),
            Action::Edit => Some((state, Flow::Edit)),
            Action::Change { .. }
            | Action::Line(_)
            | Action::Move(_)
            | Action::Scroll(_)
            | Action::Every
            | Action::Seek { .. }
            | Action::Swap
            | Action::Back
            | Action::Whole
            | Action::Split
            | Action::Audit
            | Action::Undo
            | Action::Redo
            | Action::Sign
            | Action::Notes => stays,
            Action::Search => to(Search),
            Action::Waive | Action::Withdraw => to(Reason),
            Action::Tier { .. } => to(Tier),
            Action::Versions => to(Versions),
            Action::History => to(History),
            Action::Signers => to(Signers),
            Action::Trust => to(Trust),
            Action::Help => to(Help),
            Action::Version => to(Version),
            _ => None,
        },

        (Difference, Action::Close) => to(History),
        (Ask | Keep, Action::Close) => to(Signers),
        (Pick | Define | Note | Search, Action::Close) => to(File),
        (_, Action::Close) => to(Tree),
        (Define, Action::Accept | Action::Choose(_)) => to(File),
        (Define, Action::Name { .. } | Action::Back) => stays,
        (Help | Define | Confirm | Trust, Action::Scroll(_)) => stays,
        (Reason | Note | Search | Ask, Action::Type(_) | Action::Erase) => stays,
        (Reason, Action::Accept) => to(Tree),
        (Note | Search | Pick, Action::Accept) | (Pick, Action::Choose(_) | Action::Delete) => {
            to(File)
        }
        // No name and key were typed.
        (Ask, Action::Accept) => stays,
        (Tier, Action::Accept | Action::Set(_)) => to(Confirm),
        (Confirm, Action::Yes) => Some((Tree, Flow::Configured(CONFIG))),
        (Trust, Action::Yes) => Some((Tree, Flow::Trusted)),
        (Leave, Action::Yes) => Some((Tree, Flow::Quit)),
        (Signers, Action::Add | Action::Limit | Action::Until | Action::Rotate) => to(Ask),
        // Nobody else would be left, so there is no edit to show.
        (Signers, Action::Retire | Action::Drop) => stays,
        // No key is being retired.
        (Signers, Action::Keep) => stays,
        (Keep, Action::Accept) => Some((Tree, Flow::Undone)),
        (Keep, Action::Toggle | Action::Choose(_) | Action::All) => stays,
        (Keep, Action::InCommit) => to(Ask),
        (Signers, Action::Trust) => to(Trust),
        (Versions, Action::Accept | Action::Choose(_)) => to(Tree),
        (Search, Action::Seek { .. }) => stays,
        (History, Action::Accept) => to(Difference),
        (History, Action::History) => to(Tree),
        (History, Action::Choose(_) | Action::Seek { .. } | Action::All | Action::From) => stays,
        (
            Difference,
            Action::Split | Action::Scroll(_) | Action::Change { .. } | Action::Line(_),
        ) => stays,
        (Pick | Tier | Signers | Keep | Versions | History | Difference, Action::Move(_)) => stays,
        _ => None,
    }
}

/// Run `test` for every state from `first` on, each with a repository of its own.
fn in_states(first: Doing, test: impl Fn(&Fixture, Doing) + Sync) {
    std::thread::scope(|threads| {
        let mut state = Some(first);
        while let Some(now) = state {
            let test = &test;
            threads.spawn(move || test(&changed_one(), now));
            state = next_state(now);
        }
    });
}

#[test]
fn every_action_does_its_part_in_every_state_or_nothing() {
    in_states(Doing::Tree, |repo, now| {
        let mut app = doing(repo, now);
        let mut before = screen(&mut app);
        let mut action = Some(Action::Stop);
        while let Some(does) = action {
            let marked = app.bodies().len();
            let flow = app.apply(does);
            match leads_to(now, does) {
                Some(to) => {
                    assert_eq!((app.state(), flow), to, "{does:?} in {now:?}");
                    screen(&mut app);
                    app = doing(repo, now);
                    before = screen(&mut app);
                }
                None => {
                    assert_eq!(
                        (app.state(), flow),
                        (now, Flow::Stay),
                        "{does:?} in {now:?}"
                    );
                    assert_eq!(app.bodies().len(), marked, "{does:?} in {now:?}");
                    assert_eq!(screen(&mut app), before, "{does:?} in {now:?}");
                }
            }
            action = next_action(does);
        }
    });
}

/// Commit `text` to `path` in another clone, and pull that.
fn pull(repo: &Fixture, path: &str, text: &str) {
    let other = repo.dir.path().join("other");
    let _ = fs::remove_dir_all(&other);
    run(repo.dir.path(), "git", &["clone", "-q", "repo", "other"]);
    fs::write(other.join(path), text).unwrap();
    run(&other, "git", &["commit", "-q", "-a", "-m", "theirs"]);
    repo.git(&["pull", "-q", "--ff-only", "../other", "master"]);
}

#[test]
fn a_pull_closes_only_what_is_about_something_it_changed() {
    in_states(Doing::Help, |repo, now| {
        let signers = fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
        let mut count = 0;
        // What is open about a file that stays as it is stays too, with what was typed.
        let mut app = doing(repo, now);
        let before = screen(&mut app);
        count += 1;
        pull(repo, "b/other.rs", &format!("// {count}\n"));
        if now == Doing::Trust {
            update_remembering(repo, &mut app);
        } else {
            update(repo, &mut app);
        }
        assert_eq!(app.state(), now);
        // The title has the commit, and the history the new one.
        let box_of = |said: &str| {
            // The names are read again, and until then the outline beside that box has no numbers.
            let rows = said.lines().skip(1);
            let rows = rows.filter(|row| now != Doing::Define || row.contains("│   │"));
            let rows = rows.map(str::to_owned);
            rows.collect::<Vec<_>>().join("\n")
        };
        let after = screen(&mut app);
        assert_eq!(box_of(&after), box_of(&before), "{now:?}");

        for path in ["a/one.rs", CONFIG, SIGNERS] {
            let expected = match (now, path) {
                (
                    Doing::Reason
                    | Doing::Pick
                    | Doing::Define
                    | Doing::Note
                    | Doing::Tier
                    | Doing::Confirm
                    | Doing::Versions
                    | Doing::Search
                    | Doing::History
                    | Doing::Difference,
                    "a/one.rs",
                )
                | (Doing::Tier | Doing::Confirm, CONFIG)
                | (Doing::Signers | Doing::Keep | Doing::Ask, SIGNERS) => Doing::Closed,
                // Nothing is marked any more.
                (Doing::Leave, "a/one.rs") => Doing::Tree,
                _ => now,
            };
            let mut app = doing(repo, now);
            count += 1;
            let text = match path {
                CONFIG => format!("{FILES}# {count}\n"),
                SIGNERS => format!("{signers}# {count}\n"),
                _ => format!("fn one() {{ {count} }}\nfn more() {{}}\n"),
            };
            pull(repo, path, &text);
            if now == Doing::Trust {
                update_remembering(repo, &mut app);
            } else {
                update(repo, &mut app);
            }
            let said = screen(&mut app);
            assert_eq!(app.state(), expected, "{now:?} {path}: {said}");
            if expected == Doing::Closed && now != Doing::Closed {
                assert!(said.contains(&format!("{path} changed. What")), "{said}");
                // Whoever was typing when it closed does nothing by that.
                assert_eq!(press(&mut app, "aqs\n"), Flow::Stay);
                assert_eq!(app.state(), Doing::Closed);
                assert!(app.bodies().is_empty());
                app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                assert!(matches!(app.state(), Doing::Tree | Doing::File));
            }
            repo.write(CONFIG, FILES);
            repo.write(SIGNERS, &signers);
            repo.commit("as it was");
        }
    });
}

/// The review after `change` and then `keys` on the file at `path`, which is a reason half typed.
fn asking(change: &dyn Fn(&Fixture), path: &str, keys: &str) -> (Fixture, App) {
    let repo = changed_one();
    change(&repo);
    let mut app = checkout(&repo);
    press(&mut app, "E.");
    click(&mut app, path.rsplit('/').next().unwrap());
    press(&mut app, keys);
    assert_eq!(app.state(), Doing::Reason, "{}", screen(&mut app));
    (repo, app)
}

#[test]
fn what_is_open_closes_when_the_file_is_gone_edited_or_settled() {
    let says = |change: &dyn Fn(&Fixture), keys: &str, why: &str| {
        let repo = changed_one();
        let mut app = checkout(&repo);
        screen(&mut app);
        press(&mut app, keys);
        change(&repo);
        update(&repo, &mut app);
        let said = screen(&mut app);
        assert_eq!(app.state(), Doing::Closed, "{why}: {said}");
        assert!(said.contains(why), "{why}: {said}");
    };
    let edit = |repo: &Fixture| repo.write("a/one.rs", "fn one() { on_disk() }\n");
    says(&edit, "wsoon", "a/one.rs changed");
    let remove = |repo: &Fixture| {
        fs::remove_file(repo.root().join("a/one.rs")).unwrap();
        repo.commit("remove");
    };
    says(&remove, "wsoon", "a/one.rs was removed");
    let audit = |repo: &Fixture| repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    says(
        &audit,
        "wsoon",
        "a/one.rs is compared with something else now",
    );
    says(
        &audit,
        "xwrong",
        "a/one.rs is compared with something else now",
    );
    let waive = |repo: &Fixture| repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    says(&waive, "b", "a/one.rs is compared with something else now");
    let folder = |repo: &Fixture| {
        fs::remove_dir_all(repo.root().join("b")).unwrap();
        repo.commit("remove");
    };
    says(&folder, ".Gt", "b/ is gone");
    says(&folder, ".Gtl", "no file is there");

    // The file is the same, and what was asked about it makes no sense any more.
    let add = |repo: &Fixture| {
        repo.write("a/new.rs", "fn new() {}\n");
        repo.commit("add");
    };
    let open = |repo: &Fixture| {
        let files = FILES.replace("'b/'", "'a/new.rs' = 'open'\n'b/'");
        repo.write(CONFIG, &files);
    };
    let (repo, mut app) = asking(&add, "a/new.rs", "wsoon");
    open(&repo);
    update(&repo, &mut app);
    let said = screen_at(&mut app, 160);
    assert_eq!(app.state(), Doing::Closed, "{said}");
    assert!(
        said.contains("a/new.rs cannot be marked: This file is open"),
        "{said}"
    );
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.bodies().is_empty());

    let (repo, mut app) = asking(&|_| {}, "a/two.rs", "xwrong");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    repo.sign("alice", Kind::Audit, &["a/two.rs"]);
    repo.write("a/two.rs", "fn two() {}\n");
    repo.commit("undo");
    update(&repo, &mut app);
    let said = screen_at(&mut app, 160);
    assert_eq!(app.state(), Doing::Closed, "{said}");
    assert!(
        said.contains("The last audit of a/two.rs is another one now"),
        "{said}"
    );

    // What is not committed is compared as it is on disk.
    let repo = changed_one();
    repo.write("a/one.rs", "fn one() { mine() }\n");
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "ljmlook here");
    repo.write("b/other.rs", "");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Note);
    assert!(screen(&mut app).contains("look here"));
    repo.write("a/one.rs", "fn one() { mine(2) }\n");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Closed);
}

#[test]
fn a_search_in_the_tree_goes_on_when_files_come_and_go() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "/oth");
    assert!(screen(&mut app).contains("fn other()"));
    repo.write("a/aa.rs", "");
    fs::remove_file(repo.root().join("a/two.rs")).unwrap();
    repo.commit("move things");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::Search);
    press(&mut app, "er");
    let said = screen(&mut app);
    assert!(
        said.contains("/other") && !said.contains("is not here"),
        "{said}"
    );
    // It goes back to the file, wherever that is in the tree now.
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(screen(&mut app).contains("changed()"));
}

#[test]
fn a_lost_mark_is_said_beside_what_is_in_the_status_line() {
    let lost = "a/one.rs changed and lost the mark.";
    for (keys, asked, end) in [
        ("/oth", " /other ", KeyCode::Esc),
        ("/oth", " /other ", KeyCode::Enter),
        ("q", "Quit without signing", KeyCode::Esc),
    ] {
        let repo = changed_one();
        repo.write("a/two.rs", "fn two() { 2 }\n");
        repo.commit("edit");
        let mut app = checkout(&repo);
        press(&mut app, "ana");
        assert_eq!(app.bodies()[0].files.len(), 2);
        press(&mut app, keys);
        repo.write("a/one.rs", "fn one() { 3 }\n");
        repo.commit("edit");
        update(&repo, &mut app);
        // Typing goes on, and does not take away what nobody may have read yet.
        if keys.starts_with('/') {
            press(&mut app, "er");
        }
        let said = screen_at(&mut app, 160);
        assert!(said.contains(asked) && said.contains(lost), "{said}");
        app.key(KeyEvent::new(end, KeyModifiers::NONE));
        assert_eq!(app.state(), Doing::Tree);
        let said = screen_at(&mut app, 160);
        assert!(said.contains(lost) && !said.contains(asked), "{said}");
        press(&mut app, "j");
        assert!(!screen_at(&mut app, 160).contains(lost));
    }
}

#[test]
fn the_history_of_a_path_goes_on_after_a_change_while_everything_was_shown() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    press(&mut app, "H\t");
    repo.write("a/one.rs", "fn one() { 3 }\n");
    repo.commit("edit");
    update(&repo, &mut app);
    assert_eq!(app.state(), Doing::History);
    press(&mut app, "\t");
    assert!(screen(&mut app).contains("history of a/one.rs"));
    repo.write("b/other.rs", "");
    repo.commit("other");
    update(&repo, &mut app);
    let said = screen(&mut app);
    assert!(said.contains("history of a/one.rs"), "{said}");
    // From here on it is about the version that is there now.
    repo.write("a/one.rs", "fn one() { 4 }\n");
    repo.commit("edit");
    update(&repo, &mut app);
    assert!(screen(&mut app).contains("a/one.rs changed"));
}

#[test]
fn an_open_history_shows_what_comes_in() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    press(&mut app, "H\t");
    assert!(!screen(&mut app).contains("urgent"));
    repo.sign("alice", Kind::Waive, &["a/one.rs"]);
    repo.commit("waive it");
    update(&repo, &mut app);
    let said = screen(&mut app);
    assert!(
        said.contains("urgent") && said.contains("history of everything"),
        "{said}"
    );
}

#[test]
fn nothing_is_signed_when_a_mark_no_longer_fits() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let mut count = 0;
    let change = |to: &str| match to {
        "committed" => pull(&repo, "a/one.rs", "fn one() { 3 }\n"),
        "edited" => repo.write("a/one.rs", "fn one() { 4 }\n"),
        _ => repo.sign("alice", Kind::Audit, &["a/one.rs"]),
    };
    for how in ["committed", "edited", "audited"] {
        let mut app = checkout(&repo);
        screen(&mut app);
        press(&mut app, "ana");
        assert_eq!(app.bodies()[0].files.len(), 2, "{how}");
        // The review has not noticed this yet.
        change(how);
        let before = repo.records().len();
        let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
        assert!(
            said.contains("a/one.rs changed and lost the mark. Nothing was signed."),
            "{said}"
        );
        assert!(
            said.contains("cannot be undone or redone any more: marks of a/one.rs."),
            "{said}"
        );
        assert_eq!(repo.records().len(), before, "{how}");
        let bodies = app.bodies();
        let left: Vec<&str> = bodies[0].files.iter().map(|pin| &*pin.path).collect();
        assert_eq!(left, ["a/two.rs"], "{how}");
        repo.git(&["checkout", "-q", "a"]);
        count += 1;
    }
    assert_eq!(count, 3);

    // A change of anything else does not matter, and what fits is signed for the version that was read.
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "a");
    pull(&repo, "b/other.rs", "");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    assert_eq!(repo.waiting(), [""; 0]);

    // When nobody can tell, nothing is signed either.
    repo.write("a/one.rs", "fn one() { 5 }\n");
    repo.commit("edit");
    let mut app = checkout(&repo);
    press(&mut app, "a");
    repo.write(CONFIG, "nonsense");
    let before = repo.records().len();
    let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
    assert!(said.contains("nothing was signed"), "{said}");
    assert_eq!(repo.records().len(), before);
    assert_eq!(app.bodies().len(), 1);
}

#[test]
fn nothing_is_signed_when_the_signers_were_rolled_back_or_replaced_unnoticed() {
    let roll_back = |repo: &Fixture| {
        let last = repo.report().changes.pop().unwrap().id;
        for end in ["toml", "toml.sig"] {
            fs::remove_file(repo.root().join(RECORDS).join(format!("{last}.{end}"))).unwrap();
        }
        repo.write(SIGNERS, &repo.signer("alice"));
    };
    let replace = |repo: &Fixture| {
        for folder in [RECORDS, LISTS] {
            fs::remove_dir_all(repo.root().join(folder)).unwrap();
        }
        repo.sign("alice", Kind::Audit, &[SIGNERS]);
    };
    for alarm in ["SIGNERS ROLLED BACK", "SIGNERS REPLACED"] {
        let repo = shared();
        repo.write("a/new.rs", "fn new() {}\n");
        repo.commit("add");
        repo.trust();
        let mut app = remembering(&repo);
        press(&mut app, "E.");
        click(&mut app, "new.rs");
        press(&mut app, "a");
        assert_eq!(press(&mut app, "s"), Flow::Sign, "{alarm}");
        // The review has not noticed this yet.
        match alarm {
            "SIGNERS REPLACED" => replace(&repo),
            _ => roll_back(&repo),
        }
        repo.commit("nothing to see here");
        let before = repo.records().len();
        let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
        assert!(said.contains("nobody here trusts the signers"), "{said}");
        assert_eq!(repo.records().len(), before, "{alarm}");
        // The mark still fits, so only the signers were in the way.
        assert_eq!(app.bodies()[0].files[0].path, "a/new.rs");
        assert!(screen_at(&mut app, 160).contains(alarm), "{alarm}");
    }
}

#[test]
fn a_mark_on_the_signers_is_about_the_records_that_still_count_too() {
    let repo = retired();
    with_bob_retired(&repo);
    let mut app = checkout(&repo);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    press(&mut app, "a");
    assert_eq!(app.bodies().len(), 1);
    // One more record of the key that goes, which nobody has looked at here.
    repo.sign("bob", Kind::Audit, &["a/two.rs"]);
    let said = app.sign(&repo.key("alice")).unwrap_err().to_string();
    assert!(
        said.contains(&format!("{SIGNERS} changed and lost")),
        "{said}"
    );
}

#[test]
fn what_is_new_about_the_signers_waits_for_what_is_open() {
    let repo = changed_one();
    repo.trust();
    let mut app = remembering(&repo);
    assert_eq!(app.state(), Doing::Tree);
    screen(&mut app);
    press(&mut app, "wsoon");
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("add bob");
    update_remembering(&repo, &mut app);
    assert_eq!(app.state(), Doing::Reason);
    // By the next look it is known here, but nobody has read it yet.
    repo.write("b/other.rs", "");
    repo.commit("other");
    update_remembering(&repo, &mut app);
    press(&mut app, "er\n");
    assert_eq!(app.bodies()[0].reason.as_deref(), Some("sooner"));
    assert_eq!(app.state(), Doing::Trust);
    assert!(screen(&mut app).contains("who may sign has changed"));
    update_remembering(&repo, &mut app);
    assert!(screen(&mut app).contains("who may sign has changed"));
    press(&mut app, "q");
    assert_eq!(app.state(), Doing::Tree);
    update_remembering(&repo, &mut app);
    assert_eq!(app.state(), Doing::Tree);
}

#[test]
fn nobody_trusts_signers_that_came_in_a_moment_ago() {
    let repo = changed_one();
    let mut app = remembering(&repo);
    assert_eq!(app.state(), Doing::Trust);
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.sign("alice", Kind::Audit, &[SIGNERS]);
    repo.commit("add bob");
    update_remembering(&repo, &mut app);
    assert_eq!(app.state(), Doing::Closed);
    assert!(screen(&mut app).contains("who may sign changed"));
    assert_eq!(press(&mut app, "y"), Flow::Stay);
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    // The list as it is now is asked about.
    assert_eq!(app.state(), Doing::Trust);
    assert_eq!(press(&mut app, "y"), Flow::Trusted);
}

/// What the review does once it noticed a change.
fn update(repo: &Fixture, app: &mut App) {
    let checkout = repo.repo().checkout().unwrap();
    app.update(App::new(repo.repo(), repo.report(), "HEAD").on(checkout));
}

/// The same, on a computer that remembers signers.
fn update_remembering(repo: &Fixture, app: &mut App) {
    app.update(remembering(repo));
}

#[test]
fn a_look_differs_after_everything_a_review_shows() {
    let repo = shared();
    let look = || countersign_core::watch::look(&repo.repo(), "HEAD").unwrap();
    let mut before = look();
    assert_eq!(look(), before);
    let mut differs = |what: &str| {
        let now = look();
        assert_ne!(now, before, "{what}");
        assert_eq!(look(), now, "{what}");
        before = now;
    };
    let one = repo.root().join("a/one.rs");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    differs("an edit");
    repo.write("a/one.rs", "fn one() { 22 }\n");
    differs("another edit of a file that was edited");
    // As editors save: a new file with the size and time of the old one takes its place.
    let time = fs::metadata(&one).unwrap().modified().unwrap();
    let new = repo.root().join("a/.new");
    fs::write(&new, "fn one() { 33 }\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&new)
        .unwrap()
        .set_modified(time)
        .unwrap();
    fs::rename(&new, &one).unwrap();
    differs("a file put in its place");
    repo.commit("edit");
    differs("a commit");
    repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    differs("a record");
    repo.commit("audit");
    differs("a commit of a record");
    repo.git(&["branch", "main"]);
    repo.git(&["config", "countersign.base", "main"]);
    differs("another main branch");
    repo.git(&["checkout", "-q", "-b", "other", "HEAD~1"]);
    differs("another branch");
    repo.write(CONFIG, "nonsense");
    differs("a config that cannot be read");
    repo.git(&["checkout", "-q", "."]);
    differs("a config put back");

    // Nothing is read while git writes, unless it left the lock behind.
    let lock = repo.root().join(".git/index.lock");
    fs::write(&lock, "").unwrap();
    assert_eq!(countersign_core::watch::look(&repo.repo(), "HEAD"), None);
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();
    assert_eq!(look(), before);
    fs::remove_file(lock).unwrap();
    // What cannot be looked at is something to see too.
    let nowhere = countersign_core::watch::look(&repo.repo(), "nowhere").unwrap();
    assert!(nowhere.contains("rev-parse"), "{nowhere}");
}

#[test]
fn a_review_keeps_the_place_when_files_change_by_themselves() {
    let repo = Fixture::audited("sha256");
    let long = |last: &str| {
        let lines: String = (1..=80).map(|n| format!("// line {n}\n")).collect();
        format!("{lines}{last}")
    };
    repo.write("a/one.rs", &long(""));
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    // Mark two, and read one.
    press(&mut app, "na");
    assert!(screen(&mut app).contains("╮╭ a/one.rs"));
    press(&mut app, "Nl");
    screen(&mut app);
    press(&mut app, &"j".repeat(50));
    let before = screen(&mut app);
    assert!(
        before.contains("line 51") && !before.contains("line 1 "),
        "{before}"
    );

    // A file that comes in elsewhere changes nothing here.
    repo.write("a/aa.rs", "fn new() {}\n");
    update(&repo, &mut app);
    let after = screen(&mut app);
    assert!(after.contains("line 51"), "{after}");
    assert_eq!(app.bodies()[0].files.len(), 1);
    press(&mut app, "a");
    assert_eq!(app.bodies()[0].files.len(), 2);
    press(&mut app, "a");

    // One that is not committed yet is shown as it is.
    repo.write("a/one.rs", &long("fn evil() {}\n"));
    update(&repo, &mut app);
    assert!(screen(&mut app).contains("line 51"));
    press(&mut app, "G");
    assert!(screen(&mut app).contains("fn evil()"));
}

#[test]
fn nothing_is_marked_that_came_in_a_moment_ago() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "ak");
    assert_eq!(app.bodies().len(), 1);
    for (keys, text) in [("a", "3"), ("w", "4"), ("x", "5")] {
        repo.write("a/one.rs", &format!("fn one() {{ {text} }}\n"));
        repo.commit("edit");
        update(&repo, &mut app);
        assert_eq!(app.bodies().len(), 0, "{keys}");
        press(&mut app, keys);
        assert!(screen(&mut app).contains("This changed a moment ago"));
        assert_eq!(app.state(), Doing::Tree, "{keys}");
        assert!(app.bodies().is_empty(), "{keys}");
    }
    // Once it was said, or another file is chosen, the keys work again.
    press(&mut app, "a");
    assert_eq!(app.bodies().len(), 1);

    // The other file, when this one is gone.
    repo.git(&["checkout", "-q", "HEAD~4"]);
    repo.write("a/three.rs", "");
    repo.commit("another");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, ".G");
    click(&mut app, "three.rs");
    repo.git(&["checkout", "-q", "HEAD~1"]);
    update(&repo, &mut app);
    let said = screen(&mut app);
    assert!(
        said.contains("a/three.rs is gone, so this is another file."),
        "{said}"
    );
    press(&mut app, "a");
    assert!(app.bodies().is_empty());
}

#[test]
fn a_failed_read_is_said_once() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "a");
    repo.write(CONFIG, "nonsense");
    app.keep(&repo.try_report().err().unwrap());
    let said = screen(&mut app);
    assert!(
        said.contains("not up to date") && said.contains("invalid"),
        "{said}"
    );
    press(&mut app, "j");
    let said = screen(&mut app);
    assert!(
        said.contains("not up to date") && !said.contains("invalid"),
        "{said}"
    );
    assert_eq!(app.bodies().len(), 1);
    app.keep(&repo.try_report().err().unwrap());
    repo.write(CONFIG, FILES);
    update(&repo, &mut app);
    let said = screen(&mut app);
    assert!(
        !said.contains("not up to date") && !said.contains("invalid"),
        "{said}"
    );
    assert_eq!(app.bodies().len(), 1);
}

#[test]
fn a_file_is_compared_with_any_version_that_was_signed() {
    let repo = Fixture::audited("sha256");
    for text in ["fn one() { 1 }\n", "fn one() { 2 }\n"] {
        repo.write("a/one.rs", text);
        repo.commit("edit");
        repo.sign("alice", Kind::Audit, &["a/one.rs"]);
    }
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    click(&mut app, "one.rs");
    // It is audited, so nothing is taken out here until another version is chosen.
    let said = screen_at(&mut app, 200);
    assert!(
        !said.contains("since") && said.contains("fn one() { 2 }"),
        "{said}"
    );
    press(&mut app, "b");
    let said = screen_at(&mut app, 200);
    assert!(said.contains("compare a/one.rs with"), "{said}");
    assert!(said.matches("audited").count() >= 3, "{said}");
    // The last one is what is there now.
    press(&mut app, "j\n");
    assert!(screen_at(&mut app, 200).contains("Same content as the"));
    press(&mut app, "bj\n");
    let said = screen_at(&mut app, 200);
    assert!(
        said.contains("- fn one() { 1 }") || said.contains("-fn one() { 1 }"),
        "{said}"
    );
    assert!(said.contains("since audited"), "{said}");
    // The choice stays when something else changes, and a version can be given up again.
    repo.write("b/other.rs", "");
    repo.commit("other");
    update(&repo, &mut app);
    assert!(screen_at(&mut app, 200).contains("since audited"));
    press(&mut app, "bg\n");
    assert!(!screen_at(&mut app, 200).contains("since audited"));

    // Whoever marks it is told what they looked at, and signs the change since the last audit.
    repo.write("a/one.rs", "fn one() { 3 }\n");
    repo.commit("edit");
    update(&repo, &mut app);
    press(&mut app, "bG\n");
    screen(&mut app);
    press(&mut app, "aa");
    assert!(screen_at(&mut app, 200).contains("you saw what changed since the audited"));
    let base = app.bodies()[0].files[0].base.clone();
    assert_eq!(base.unwrap().len(), 64);
}

fn ctrl(app: &mut App, key: char) {
    app.key(KeyEvent::new(KeyCode::Char(key), KeyModifiers::CONTROL));
}

/// The paths that a signature would cover now, each with what it would say.
fn marked(app: &App) -> Vec<String> {
    let bodies = app.bodies();
    let said = bodies.iter().flat_map(|body| {
        let reason = body.reason.clone().unwrap_or_default();
        let pins = body.files.iter();
        pins.map(move |pin| format!("{:?} {} {reason}", body.kind, pin.path))
    });
    said.map(|said| said.trim_end().to_owned()).collect()
}

/// Press `ctrl` and `key`, and read the status line under the files.
fn step(app: &mut App, key: char) -> String {
    ctrl(app, key);
    screen_at(app, 200)
}

#[test]
fn marks_waivers_and_withdrawals_are_undone_and_redone() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    assert!(step(&mut app, 'z').contains("There is nothing to undo."));
    assert!(step(&mut app, 'y').contains("There is nothing to redo."));

    press(&mut app, "awsoon\nxbad\na");
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    let states = [
        vec![],
        vec!["Audit a/one.rs"],
        vec!["Waive a/one.rs soon"],
        vec!["Waive a/one.rs soon", "Withdraw a/one.rs bad"],
        vec!["Audit a/one.rs", "Withdraw a/one.rs bad"],
    ];
    let steps = [
        "mark a/one.rs as audited.",
        "mark a/one.rs as waived.",
        "withdraw the last audit of a/one.rs.",
        "mark a/one.rs as audited.",
    ];
    assert_eq!(marked(&app), states[4]);
    for _ in 0..2 {
        for at in (0..4).rev() {
            let said = step(&mut app, 'z');
            assert!(said.contains(&format!("Undid: {}", steps[at])), "{said}");
            assert_eq!(marked(&app), states[at]);
        }
        assert!(step(&mut app, 'z').contains("nothing to undo"));
        for at in 0..4 {
            let said = step(&mut app, 'y');
            assert!(said.contains(&format!("Redid: {}", steps[at])), "{said}");
            assert_eq!(marked(&app), states[at + 1]);
        }
        assert!(step(&mut app, 'y').contains("nothing to redo"));
    }

    // Taking a mark or a withdrawal off is a step too.
    press(&mut app, "ax");
    assert_eq!(marked(&app), [""; 0]);
    assert!(step(&mut app, 'z').contains("Undid: do not withdraw the last audit of a/one.rs."));
    assert!(step(&mut app, 'z').contains("Undid: unmark a/one.rs."));
    assert_eq!(marked(&app), states[4]);
    // The buttons do the same. Something new ends what could be redone.
    screen_at(&mut app, 200);
    let said = screen_at(&mut app, 200);
    assert!(said.contains("ctrl-z undo") && said.contains("ctrl-y redo"));
    mouse(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        find(&said, "ctrl-y redo"),
    );
    assert_eq!(marked(&app), ["Withdraw a/one.rs bad"]);
    press(&mut app, "a");
    assert!(step(&mut app, 'y').contains("nothing to redo"));
}

#[test]
fn undo_passes_over_moving_around_and_settings() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "a.Gdz");
    press(&mut app, "g");
    let said = step(&mut app, 'z');
    assert!(
        said.contains("Undid: mark a/one.rs as audited.") && said.contains("╮╭"),
        "{said}"
    );
    assert_eq!(app.bodies().len(), 0);
    assert!(step(&mut app, 'z').contains("nothing to undo"));
}

#[test]
fn undo_and_redo_answer_nothing_that_is_open() {
    let signers = |repo: &Fixture| fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
    in_states(Doing::Help, |repo, now| {
        let mut app = doing(repo, now);
        let (before, config, list) = (marked(&app), config_of(repo), signers(repo));
        for key in ['z', 'y'] {
            let key = KeyEvent::new(KeyCode::Char(key), KeyModifiers::CONTROL);
            assert_eq!(app.key(key), Flow::Stay, "{now:?}");
            assert_eq!(app.state(), now);
        }
        assert_eq!(marked(&app), before, "{now:?}");
        assert_eq!((config_of(repo), signers(repo)), (config, list), "{now:?}");
    });
}

#[test]
fn steps_about_a_file_that_changed_are_gone() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    // Changed by a pull or on disk, while the steps are there to undo or to redo.
    for (pulls, undone) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut app = checkout(&repo);
        screen(&mut app);
        press(&mut app, "ana");
        assert_eq!(marked(&app), ["Audit a/one.rs", "Audit a/two.rs"]);
        if undone {
            ctrl(&mut app, 'z');
            ctrl(&mut app, 'z');
        }
        if pulls {
            pull(&repo, "a/one.rs", "fn one() { 3 }\n");
        } else {
            repo.write("a/one.rs", "fn one() { 4 }\n");
        }
        update(&repo, &mut app);
        let said = screen_at(&mut app, 200);
        assert!(
            said.contains("These steps cannot be undone or redone any more: marks of a/one.rs."),
            "{said}"
        );
        let (key, left) = if undone {
            ('y', vec!["Audit a/two.rs"])
        } else {
            ('z', vec![])
        };
        assert!(step(&mut app, key).contains("mark a/two.rs as audited."));
        assert!(step(&mut app, key).contains("There is nothing to"));
        assert_eq!(marked(&app), left);
        repo.git(&["checkout", "-q", "a"]);
        repo.write("a/one.rs", "fn one() { 1 }\n");
        repo.commit("back");
    }

    // A change of another file takes nothing away.
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "a");
    pull(&repo, "b/other.rs", "// new\n");
    update(&repo, &mut app);
    assert!(step(&mut app, 'z').contains("Undid: mark a/one.rs as audited."));
}

#[test]
fn what_is_signed_cannot_be_undone() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    press(&mut app, "a");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    let records = repo.records().len();
    update(&repo, &mut app);
    assert!(step(&mut app, 'z').contains("There is nothing to undo."));
    assert_eq!(repo.records().len(), records);
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn signing_says_which_steps_about_other_files_are_gone() {
    // The other file changes before everything is read to sign, or after that.
    for is_before in [true, false] {
        let repo = changed_one();
        repo.write("a/two.rs", "fn two() { 2 }\n");
        repo.commit("edit");
        let mut app = checkout(&repo);
        screen(&mut app);
        press(&mut app, "ana");
        press(&mut app, "a");
        assert_eq!(marked(&app), ["Audit a/one.rs"]);
        let change = || repo.write("a/two.rs", "fn two() { 3 }\n");
        if is_before {
            change();
        }
        assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
        if !is_before {
            change();
        }
        let mut fresh = checkout(&repo);
        fresh.after_signing(app, 1);
        let said = screen_at(&mut fresh, 220);
        assert!(
            said.contains("Signed 1 file. Commit .countersign/ to share it. These steps cannot")
                && said.contains("any more: marks of a/two.rs."),
            "{said}"
        );
        assert!(step(&mut fresh, 'z').contains("nothing to undo"));
    }

    // That what was signed is no step any more goes without saying.
    let repo = changed_one();
    let mut app = checkout(&repo);
    press(&mut app, "a");
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 1);
    let mut fresh = checkout(&repo);
    fresh.after_signing(app, 1);
    let said = screen_at(&mut fresh, 220);
    assert!(
        said.contains("Signed 1 file.") && !said.contains("These steps"),
        "{said}"
    );
}

#[test]
fn an_error_while_signing_says_which_steps_are_gone() {
    let repo = changed_one();
    repo.write("a/two.rs", "fn two() { 2 }\n");
    repo.commit("edit");
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "anaa");
    assert_eq!(marked(&app), ["Audit a/one.rs"]);
    repo.write("a/two.rs", "fn two() { 3 }\n");
    let said = app.sign(&repo.key("bob")).unwrap_err().to_string();
    assert!(
        said.contains(&format!("is not in {SIGNERS}. These steps cannot"))
            && said.ends_with("any more: marks of a/two.rs."),
        "{said}"
    );
}

#[test]
fn the_message_about_lost_steps_names_their_kind() {
    let repo = Fixture::audited("sha256");
    repo.write(CONFIG, &(config_of(&repo) + "# mine\n"));
    repo.commit("config");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    click(&mut app, "● config.toml");
    press(&mut app, "a");
    assert_eq!(marked(&app), [format!("Audit {CONFIG}")]);
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    screen(&mut app);
    click(&mut app, "✓ one.rs");
    assert_eq!(press(&mut app, "tgy"), Flow::Configured(CONFIG));
    update(&repo, &mut app);
    let said = screen_at(&mut app, 220);
    assert!(
        said.contains(&format!("any more: marks of {CONFIG}.")),
        "{said}"
    );
    // The edit itself is still a step.
    assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
}

#[test]
fn a_mark_that_somebody_else_withdrew_meanwhile_does_not_come_back() {
    let repo = Fixture::audited("sha256");
    repo.write("a/new.rs", "fn new() {}\n");
    repo.commit("new");
    let mut app = checkout(&repo);
    press(&mut app, "a");
    ctrl(&mut app, 'z');
    repo.sign("alice", Kind::Audit, &["a/new.rs"]);
    repo.sign("alice", Kind::Withdraw, &["a/new.rs"]);
    update(&repo, &mut app);
    let said = step(&mut app, 'y');
    assert!(
        said.contains("Nothing was changed. These steps cannot be undone")
            && said.contains("marks of a/new.rs."),
        "{said}"
    );
    assert_eq!(app.bodies().len(), 0);
    assert!(step(&mut app, 'y').contains("nothing to redo"));
}

#[test]
fn notes_are_undone_and_redone() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    press(&mut app, "mab\n");
    press(&mut app, "mc\n");
    press(&mut app, "Md");
    let notes = || repo.cli(&["notes"]).1;
    assert_eq!(notes(), "No notes.\n");
    let said = step(&mut app, 'z');
    assert!(
        said.contains("Undid: delete the note on a/one.rs:1.") && said.contains("✎ abc"),
        "{said}"
    );
    assert!(notes().contains("note: abc\n"));
    assert!(step(&mut app, 'z').contains("Undid: change the note on a/one.rs:1."));
    assert!(notes().contains("note: ab\n"));
    assert!(step(&mut app, 'z').contains("Undid: write the note on a/one.rs:1."));
    assert_eq!(notes(), "No notes.\n");
    assert!(step(&mut app, 'y').contains("Redid: write the note on a/one.rs:1."));
    assert!(step(&mut app, 'y').contains("✎ abc"));

    // A note that nobody changed is no step.
    press(&mut app, "m\n");
    assert!(step(&mut app, 'y').contains("Redid: delete the note"));
    ctrl(&mut app, 'z');

    // Notes that somebody else writes meanwhile stay, and a note they changed is not touched.
    let file = repo.root().join(".git/countersign/notes.toml");
    let text = fs::read_to_string(&file).unwrap();
    let other = "\n[[note]]\npath = \"b/other.rs\"\nline = 1\ncode = \"\"\ntext = \"theirs\"\n";
    fs::write(&file, format!("{text}{other}")).unwrap();
    ctrl(&mut app, 'z');
    assert!(notes().contains("note: ab\n") && notes().contains("note: theirs\n"));
    let text = fs::read_to_string(&file).unwrap();
    let changed = text.replace("\"ab\"", "\"mine\"");
    fs::write(&file, &changed).unwrap();
    let said = step(&mut app, 'z');
    assert!(said.contains("Nothing was changed."), "{said}");
    assert!(said.contains("✎ mine"), "{said}");
    assert_eq!(fs::read_to_string(&file).unwrap(), changed);
    assert!(step(&mut app, 'z').contains("nothing to undo"));
}

#[test]
fn a_step_about_a_note_is_gone_when_its_file_changes() {
    let repo = changed_one();
    let mut app = checkout(&repo);
    screen(&mut app);
    press(&mut app, "ljmfix\n");
    repo.write("a/one.rs", "fn one() { more() }\n");
    update(&repo, &mut app);
    let said = screen_at(&mut app, 200);
    assert!(said.contains("any more: notes on a/one.rs."), "{said}");
    assert!(step(&mut app, 'z').contains("nothing to undo"));
    assert!(repo.cli(&["notes"]).1.contains("note: fix\n"));
}

#[test]
fn a_step_that_cannot_be_written_stays() {
    let repo = Fixture::new("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    press(&mut app, "nnn\n");
    screen(&mut app);
    press(&mut app, "mab\n");
    let file = repo.root().join(".git/countersign/notes.toml");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, "note = 1\n").unwrap();
    assert!(step(&mut app, 'z').contains("invalid notes in"));
    assert!(step(&mut app, 'y').contains("nothing to redo"));
    fs::write(&file, text).unwrap();
    assert!(step(&mut app, 'z').contains("Undid: write the note"));
    fs::write(&file, "note = 1\n").unwrap();
    assert!(step(&mut app, 'y').contains("invalid notes in"));
    fs::remove_file(&file).unwrap();
    assert!(step(&mut app, 'y').contains("Redid: write the note"));
}

fn ctrl_flow(app: &mut App, key: char) -> Flow {
    app.key(KeyEvent::new(KeyCode::Char(key), KeyModifiers::CONTROL))
}

#[test]
fn edits_of_tiers_and_signers_are_undone_and_redone() {
    let repo = Fixture::audited("sha256");
    let list = || fs::read_to_string(repo.root().join(SIGNERS)).unwrap();
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    click(&mut app, "✓ one.rs");
    assert_eq!(press(&mut app, "tgy"), Flow::Configured(CONFIG));
    let mut app = configured(&repo, app);
    let (config, signers) = (config_of(&repo), list());
    let add = format!("Sabob {}\n", repo.public("bob"));
    press(&mut app, &add);
    assert_eq!(press(&mut app, "y"), Flow::Configured(SIGNERS));
    let mut app = configured(&repo, app);
    let with_bob = list();
    assert_ne!(with_bob, signers);

    for _ in 0..2 {
        assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
        let said = screen_at(&mut app, 200);
        assert!(said.contains("Undid: ") && said.contains("bob"), "{said}");
        assert_eq!(
            (config_of(&repo), list()),
            (config.clone(), signers.clone())
        );
        app = configured(&repo, app);
        assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
        let said = screen_at(&mut app, 200);
        assert!(said.contains("Undid: Set a/one.rs to generated."), "{said}");
        assert_eq!(config_of(&repo), FILES);
        app = configured(&repo, app);
        assert_eq!(repo.waiting(), [""; 0]);

        assert_eq!(ctrl_flow(&mut app, 'y'), Flow::Undone);
        assert_eq!(config_of(&repo), config);
        app = configured(&repo, app);
        assert_eq!(ctrl_flow(&mut app, 'y'), Flow::Undone);
        assert_eq!(list(), with_bob);
        app = configured(&repo, app);
    }

    // A commit of what was written changes nothing about it.
    repo.commit("bob");
    update(&repo, &mut app);
    assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
    assert_eq!(list(), signers);
}

#[test]
fn a_control_file_is_only_put_back_while_it_is_what_the_review_wrote() {
    for (noticed, undone) in [(true, false), (true, true), (false, false), (false, true)] {
        let repo = Fixture::audited("sha256");
        let mut app = App::new(repo.repo(), repo.report(), "HEAD");
        screen(&mut app);
        click(&mut app, "✓ one.rs");
        press(&mut app, "tgy");
        let mut app = configured(&repo, app);
        let key = if undone {
            ctrl(&mut app, 'z');
            app = configured(&repo, app);
            'y'
        } else {
            'z'
        };
        let theirs = config_of(&repo) + "# theirs\n";
        repo.write(CONFIG, &theirs);
        let lost = format!("These steps cannot be undone or redone any more: edits of {CONFIG}.");
        if noticed {
            update(&repo, &mut app);
            assert!(screen_at(&mut app, 200).contains(&lost));
        } else {
            let said = step(&mut app, key);
            assert!(
                said.contains(&format!("Nothing was changed. {lost}")),
                "{said}"
            );
        }
        assert!(step(&mut app, key).contains("There is nothing to"));
        assert_eq!(config_of(&repo), theirs);
    }
}

#[test]
fn a_mark_comes_back_after_the_edit_that_it_needs() {
    let repo = Fixture::audited("sha256");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    press(&mut app, ".G");
    press(&mut app, "tly");
    let mut app = configured(&repo, app);
    press(&mut app, "l");
    click(&mut app, "other.rs");
    press(&mut app, "a");
    assert_eq!(marked(&app), ["Audit b/other.rs"]);
    ctrl(&mut app, 'z');
    assert_eq!(ctrl_flow(&mut app, 'z'), Flow::Undone);
    let mut app = configured(&repo, app);
    assert_eq!(config_of(&repo), FILES);
    assert_eq!(ctrl_flow(&mut app, 'y'), Flow::Undone);
    let mut app = configured(&repo, app);
    assert!(step(&mut app, 'y').contains("Redid: mark b/other.rs as audited."));
    assert_eq!(marked(&app), ["Audit b/other.rs"]);
}

#[test]
fn two_versions_are_shown_side_by_side_where_there_is_room() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\nfn more() {}\n");
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen_at(&mut app, 200);
    press(&mut app, "ld");
    let said = screen_at(&mut app, 200);
    let row = said.lines().find(|row| row.contains("fn one() { 1 }"));
    assert!(row.unwrap().contains("1 fn one() {}"), "{said}");
    // On a narrower screen they are one below the other, and come back.
    let said = screen_at(&mut app, 100);
    let row = said.lines().find(|row| row.contains("fn one() { 1 }"));
    assert!(!row.unwrap().contains("fn one() {}"), "{said}");
    screen_at(&mut app, 200);
    // What the reader does works in the new version.
    press(&mut app, "jmhere\n");
    let said = screen_at(&mut app, 200);
    assert!(said.contains("✎ here"), "{said}");
    press(&mut app, "d");
    let said = screen_at(&mut app, 200);
    assert!(
        said.contains("✎ here") && said.contains("-fn one() {}"),
        "{said}"
    );
}

#[test]
fn a_jump_opens_beside_what_is_read() {
    let repo = Fixture::new("sha256");
    repo.write("a/one.rs", "fn one() {\n    two();\n}\n");
    repo.write("a/two.rs", "fn two() {\n    one();\n}\n");
    repo.commit("calls");
    // Nothing else waits, so a mark does not go on to another file.
    let others = [CONFIG, SIGNERS, "a/Cargo.toml", "a/one.rs"];
    repo.sign("alice", Kind::Audit, &others);
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    click(&mut app, "✓ one.rs");
    ctrl(&mut app, 'w');
    assert!(screen_at(&mut app, 200).contains("Nothing is open beside this"));
    press(&mut app, "l|");
    let said = screen_at(&mut app, 200);
    assert_eq!(said.matches(" a/one.rs ").count(), 2, "{said}");
    // The jump leaves one.rs on the left, and the mark is for what has the keys.
    let left_of = |app: &mut App, first: &str, second: &str| {
        let said = screen_at(app, 200);
        let row = said.lines().nth(1).unwrap().to_owned();
        let at = row.find(first).zip(row.find(second));
        assert!(at.is_some_and(|(first, second)| first < second), "{said}");
    };
    press(&mut app, "j\t");
    press_with_names(&mut app, KeyCode::Enter);
    left_of(&mut app, " a/one.rs ", " a/two.rs ");
    press(&mut app, "a");
    assert_eq!(app.bodies()[0].files[0].path, "a/two.rs");
    // On a narrow screen the first is on top.
    let said = screen_at(&mut app, 100);
    let at = |name: &str| said.lines().position(|row| row.contains(name));
    assert!(
        at("─ a/one.rs ").or(at(" a/one.rs ")) < at(" a/two.rs "),
        "{said}"
    );
    // From there a jump goes to the first pane, and ctrl-o takes that back.
    press(&mut app, "j\t\n");
    ctrl(&mut app, 'o');
    left_of(&mut app, " a/one.rs ", " a/two.rs ");
    ctrl(&mut app, 'w');
    press(&mut app, "a");
    assert_eq!(app.bodies().len(), 0);

    // Both stay when something changes, and the one that did is read again.
    repo.write("a/one.rs", "fn one() {\n    two(1);\n}\n");
    repo.commit("edit");
    update(&repo, &mut app);
    left_of(&mut app, " a/one.rs ", " a/two.rs ");
    assert!(screen_at(&mut app, 200).contains("two(1);"));
    press(&mut app, "|");
    assert!(!screen_at(&mut app, 200).contains(" a/one.rs "));
}

#[test]
fn a_search_finds_text_in_a_file_and_paths_in_the_tree() {
    let repo = Fixture::audited("sha256");
    let lines: String = (1..=90).map(|n| format!("// line {n}\n")).collect();
    repo.write("a/one.rs", &format!("{lines}fn Needle() {{}}\n// needle\n"));
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    press(&mut app, "l/needle");
    let said = screen(&mut app);
    assert!(
        said.contains("fn Needle()") && said.contains("/needle"),
        "{said}"
    );
    app.key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    press(&mut app, "\n");
    press(&mut app, "mfound\n");
    screen(&mut app);
    press(&mut app, "J");
    let said = screen(&mut app);
    let row = said.lines().position(|row| row.contains("// needle"));
    let note = said.lines().position(|row| row.contains("✎ found"));
    assert_eq!(row.map(|row| row + 1), note, "{said}");
    // One that is not there is said, and esc goes back to where it started.
    press(&mut app, "g/line 70");
    assert!(screen(&mut app).contains("// line 70"));
    press(&mut app, "x");
    assert!(screen(&mut app).contains("is not here"));
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    let said = screen(&mut app);
    assert!(
        said.contains("// line 1 ") && !said.contains("// line 70"),
        "{said}"
    );

    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    press(&mut app, "z/OTHER");
    assert!(screen(&mut app).contains("is not here"));
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!screen(&mut app).contains("other.rs"));
    press(&mut app, "/other\n");
    assert!(screen(&mut app).contains("╮╭ b/other.rs"));
}

#[test]
fn ctrl_f_opens_the_same_search_as_the_slash() {
    let repo = Fixture::audited("sha256");
    let lines: String = (1..=90).map(|n| format!("// line {n}\n")).collect();
    repo.write("a/one.rs", &format!("{lines}fn needle() {{}}\n"));
    repo.commit("edit");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);

    // In an open file it finds text, also while the outline is chosen from.
    for (keys, state) in [("l", Doing::File), ("o", Doing::Outline)] {
        press(&mut app, keys);
        assert_eq!(app.state(), state);
        ctrl(&mut app, 'f');
        assert_eq!(app.state(), Doing::Search);
        press(&mut app, "need");
        // Once more it types nothing and leaves the search open.
        ctrl(&mut app, 'f');
        press(&mut app, "le");
        let said = screen(&mut app);
        assert!(
            said.contains("fn needle()") && said.contains("/needle"),
            "{said}"
        );
        app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!screen(&mut app).contains("// line 90"));
    }

    // In the tree it finds a path.
    press(&mut app, "qq");
    assert_eq!(app.state(), Doing::Tree);
    ctrl(&mut app, 'f');
    press(&mut app, "other\n");
    assert!(screen(&mut app).contains("╮╭ b/other.rs"));
}

/// 200 audited lines. Since then line 20 is another, one was added after 100, and 180 was taken out.
fn three_changes() -> (Fixture, App) {
    let repo = Fixture::new("sha256");
    let line = |line: u32| format!("line {line}.\n");
    repo.write("a/one.rs", &(1..=200).map(line).collect::<String>());
    repo.commit("long");
    repo.sign_all("alice");
    let now = (1..=200).map(|at| match at {
        20 => "other 20.\n".to_owned(),
        100 => line(at) + "added.\n",
        180 => String::new(),
        _ => line(at),
    });
    repo.write("a/one.rs", &now.collect::<String>());
    repo.commit("edit");
    let app = checkout(&repo);
    (repo, app)
}

/// What the scrollbar has beside the text: how far down each marked cell is, and its color.
fn marks_on_bar(app: &mut App) -> Vec<(u16, Color)> {
    let mut terminal = Terminal::new(TestBackend::new(110, 24)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let marked = |row: &u16| ["▐", "█"].contains(&buffer[(109, *row)].symbol());
    let rows = (0..24).filter(marked);
    rows.map(|row| (row, buffer[(109, row)].fg)).collect()
}

#[test]
fn the_changes_of_a_file_are_on_its_scrollbar_and_its_frame() {
    let (_repo, mut app) = three_changes();
    // Beside the tree it starts at the first change too.
    let said = screen(&mut app);
    assert!(
        said.contains("other 20.") && said.contains(" change 1 of 3 ↓ 2 below ─"),
        "{said}"
    );
    let bar = marks_on_bar(&mut app);
    let colors: Vec<Color> = bar.iter().map(|(_, color)| *color).collect();
    assert_eq!(colors, [AMBER, GREEN, RED]);
    let to = |app: &mut App, at| mouse(app, MouseEventKind::Down(MouseButton::Left), (at, 109));
    to(&mut app, bar[2].0);
    let said = screen(&mut app);
    assert!(
        said.contains("-line 180.") && said.contains(" change 3 of 3 ↑ 2 above ─"),
        "{said}"
    );
    // Where nothing changed a click goes to that part of the file.
    to(&mut app, bar[2].0 - 2);
    let said = screen(&mut app);
    assert!(said.contains(" after change 2 of 3 "), "{said}");
    press(&mut app, "CC");

    // The hints go to the nearest change that is off the screen, and the keys to the next one.
    click(&mut app, "↓ 2 below");
    let said = screen(&mut app);
    assert!(
        said.contains("+added.") && said.contains(" change 2 of 3 ↑ 1 above ↓ 1 below "),
        "{said}"
    );
    click(&mut app, "↑ 1 above");
    assert!(screen(&mut app).contains(" change 1 of 3 "));
    assert_eq!(app.state(), Doing::Tree);
    press(&mut app, "cc");
    assert!(screen(&mut app).contains(" change 3 of 3 "));
    press(&mut app, "c");
    assert!(screen(&mut app).contains("No change after this line."));
    press(&mut app, "C");
    assert!(screen(&mut app).contains(" change 2 of 3 "));

    // An open file has the same.
    press(&mut app, "lg");
    let said = screen(&mut app);
    assert!(said.contains(" before change 1 of 3 "), "{said}");
    press(&mut app, "c");
    assert!(screen(&mut app).contains(" change 1 of 3 "));
    // Shown whole, nothing is marked.
    press(&mut app, "fc");
    let said = screen(&mut app);
    assert!(
        said.contains("No changes are marked here.") && !said.contains("of 3"),
        "{said}"
    );
    assert_eq!(marks_on_bar(&mut app), []);
}

#[test]
fn a_narrow_frame_still_has_the_hints() {
    let (_repo, mut app) = three_changes();
    screen(&mut app);
    press(&mut app, "c");
    for (width, part) in [(62, " change 2 of 3 ↑1 ↓1 "), (48, " 2/3 ↑1 ↓1 ")] {
        let said = screen_at(&mut app, width);
        assert!(said.contains(part), "{said}");
    }
    for width in 1..48 {
        screen_at(&mut app, width);
        screen_of(&mut app, width, 4);
    }
}

#[test]
fn a_comparison_in_the_history_has_its_changes_on_the_frame_too() {
    let (_repo, mut app) = three_changes();
    press(&mut app, "H\n");
    let said = screen(&mut app);
    assert!(said.contains(" change 1 of 3 ↓ 2 below "), "{said}");
    click(&mut app, "↓ 2 below");
    assert!(screen(&mut app).contains(" change 2 of 3 "));
    let bar = marks_on_bar(&mut app);
    let last = (bar[2].0, 109);
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), last);
    assert!(screen(&mut app).contains(" change 3 of 3 "));
    assert_eq!(app.state(), Doing::Difference);
}

#[test]
fn marking_warns_of_changes_that_were_never_on_the_screen() {
    let said_after = |keys: &[&str]| {
        let (_repo, mut app) = three_changes();
        screen(&mut app);
        for keys in keys {
            press(&mut app, keys);
            screen_at(&mut app, 200);
        }
        press(&mut app, "a");
        assert_eq!(marked(&app), ["Audit a/one.rs"]);
        screen(&mut app)
    };
    let said = said_after(&[]);
    assert!(
        said.contains(
            "Marked a/one.rs as audited, but 2 of its 3 changes were never all on the screen."
        ),
        "{said}"
    );
    let said = said_after(&["c"]);
    assert!(
        said.contains("1 of its 3 changes was never all on the screen"),
        "{said}"
    );
    // However it was shown, and in whichever pane.
    for keys in [
        &["c", "c"] as &[&str],
        &["l", "c", "d", "c", "d"],
        &["c", "c", "f"],
        &["c", "c", "f", "f"],
        &["l", "|", "c", "c", "|"],
    ] {
        let said = said_after(keys);
        assert!(!said.contains("never all"), "{keys:?}: {said}");
    }
    // The whole file has nothing of what was taken out.
    let said = said_after(&["l", "f", "G"]);
    assert!(said.contains("were never all on the screen"), "{said}");
}

#[test]
fn marking_warns_by_what_the_pane_from_beside_shows() {
    // One pane shows the file whole and the other what changed in it, either way round.
    for keys in [["l", "f", "|", "f"], ["l", "|", "f", "g"]] {
        let (_repo, mut app) = three_changes();
        screen_at(&mut app, 200);
        for keys in keys {
            press(&mut app, keys);
            screen_at(&mut app, 200);
        }
        ctrl(&mut app, 'w');
        screen_at(&mut app, 200);
        press(&mut app, "a");
        assert_eq!(marked(&app), ["Audit a/one.rs"]);
        let said = screen_at(&mut app, 200);
        assert!(
            said.contains("2 of its 3 changes were never all on the screen"),
            "{keys:?}: {said}"
        );
    }
}

#[test]
fn a_long_change_counts_as_shown_once_all_of_it_was() {
    let repo = Fixture::audited("sha256");
    let lines: String = (1..=50).map(|line| format!("// line {line}.\n")).collect();
    repo.write("a/one.rs", &lines);
    repo.commit("edit");
    for (pages, warns) in [(1, true), (4, false)] {
        let mut app = checkout(&repo);
        screen(&mut app);
        // What is below a box was not seen.
        press(&mut app, "l?");
        screen(&mut app);
        press(&mut app, "?");
        for _ in 0..pages {
            screen(&mut app);
            press(&mut app, " ");
        }
        press(&mut app, "a");
        let said = screen(&mut app);
        let warned = said.contains("but its only change was never all on the screen.");
        assert_eq!(warned, warns, "{said}");
    }
}

#[test]
fn what_was_shown_is_kept_when_another_file_changes() {
    let (repo, mut app) = three_changes();
    screen(&mut app);
    for _ in 0..2 {
        press(&mut app, "c");
        screen(&mut app);
    }
    pull(&repo, "b/other.rs", "// new\n");
    update(&repo, &mut app);
    press(&mut app, "a");
    let said = screen(&mut app);
    assert!(!said.contains("never all"), "{said}");
}

#[test]
fn the_frame_says_which_function_goes_on() {
    let repo = Fixture::new("sha256");
    let body: String = (1..=90)
        .map(|n| format!("        let _{n} = {n};\n"))
        .collect();
    let text = format!("struct A;\nimpl A {{\n    fn long(&self) {{\n{body}    }}\n}}\n");
    repo.write("a/one.rs", &text);
    repo.commit("long");
    let mut app = App::new(repo.repo(), repo.report(), "HEAD");
    screen(&mut app);
    click(&mut app, "◆ one.rs");
    press(&mut app, "l");
    assert!(!screen(&mut app).contains("↑ 3"));
    press(&mut app, &"j".repeat(60));
    let said = screen(&mut app);
    assert!(
        said.lines()
            .nth(1)
            .unwrap()
            .contains("↑ 3 A · fn long(&self) {"),
        "{said}"
    );
}

/// What `check` says on a computer that was told only `value`, as in CI.
fn check_told(repo: &Fixture, value: &str) -> (i32, String) {
    let mut check = repo.program(&repo.root());
    let empty = repo.dir.path().join("empty");
    let check = check.env("XDG_STATE_HOME", empty).env(VARIABLE, value);
    let out = check.arg("check").output().unwrap();
    let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    (out.status.code().unwrap(), said)
}

fn numbers(repo: &Fixture) -> Vec<String> {
    let changes = repo.report().changes.into_iter();
    changes.map(|change| change.digest).collect()
}

/// Bob, who may push anything, puts himself on a new list under alice's name and signs that first, with other
/// code. `id` is the ID of the repository that his list says.
fn replace_signers(repo: &Fixture, id: &str) {
    for folder in [RECORDS, LISTS] {
        fs::remove_dir_all(repo.root().join(folder)).unwrap();
    }
    let list = LIST.replace(ID, id) + &repo.signer("bob").replace("bob", "alice");
    repo.write(SIGNERS, &list);
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("nothing to see here");
    repo.sign_all("bob");
    repo.commit("audit");
    assert_eq!(repo.waiting(), [""; 0]);
}

#[test]
fn nobody_can_replace_the_signers_unnoticed() {
    for id in [ID, "fedcba9876543210fedcba9876543210"] {
        let repo = Fixture::audited("sha256");
        assert_eq!(repo.cli(&["check"]).0, 0);
        let first = numbers(&repo).remove(0);
        replace_signers(&repo, id);
        check_shows(&repo, 1, "THE SIGNERS OF THIS REPOSITORY WERE REPLACED");
        check_shows(&repo, 1, "countersign: not ready");
        check_shows(&repo, 1, &first);
        let (code, said) = repo.cli(&["check", "--report"]);
        assert!(code == 0 && said.contains("WERE REPLACED"), "{said}");
        let (code, said) = repo.cli(&["notice"]);
        assert!(code == 0 && said.contains("WERE REPLACED"), "{said}");

        // Nor on a computer that was told, as CI is, or one that knows nothing.
        let (code, said) = check_told(&repo, &first);
        assert!(code == 1 && said.contains("WERE REPLACED"), "{said}");
        let (code, said) = check_told(&repo, "");
        assert!(code == 2 && said.contains("cannot tell whether"), "{said}");

        // Looking at it is not trusting it, and neither is a yes. That takes the number.
        let (code, said) = asked(&repo, ".", "trust", &[], "y\n");
        assert!(code == 1 && said.contains("WERE REPLACED"), "{said}");
        assert_eq!(asked(&repo, ".", "trust", &[&first], "").0, 2);
        assert_eq!(repo.cli(&["check"]).0, 1);
        let now = numbers(&repo).remove(0);
        assert_eq!(asked(&repo, ".", "trust", &[&now], "").0, 0);
        assert_eq!(repo.cli(&["check"]).0, 0);
    }
}

#[test]
fn another_clone_on_this_computer_knows_the_signers_too() {
    let repo = Fixture::audited("sha256");
    assert_eq!(repo.cli(&["check"]).0, 0);
    let clone = |name: &str| {
        let (from, to) = (repo.root(), repo.dir.path().join(name));
        let args = ["clone", "-q", from.to_str().unwrap(), to.to_str().unwrap()];
        run(repo.dir.path(), "git", &args);
        let out = repo.program(&to).arg("check").output().unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        (out.status.code().unwrap(), said)
    };
    let (code, said) = clone("one");
    assert_eq!(code, 0, "{said}");
    replace_signers(&repo, ID);
    let (code, said) = clone("two");
    assert!(code == 1 && said.contains("WERE REPLACED"), "{said}");
}

#[test]
fn signers_nobody_here_has_trusted_are_no_pass() {
    let repo = Fixture::audited("sha256");
    fs::create_dir_all(repo.state()).unwrap();
    check_shows(&repo, 2, "NOBODY ON THIS COMPUTER HAS TRUSTED THE SIGNERS");
    assert_eq!(repo.cli(&["check", "--report"]).0, 0);
    let (code, said) = asked(&repo, ".", "trust", &[], "n\n");
    assert!(code == 1 && said.contains("Nothing was changed"), "{said}");
    assert_eq!(repo.cli(&["check"]).0, 2);
    let (code, said) = asked(&repo, ".", "trust", &[], "y\n");
    assert_eq!(code, 0, "{said}");
    let number = numbers(&repo).remove(0);
    let who = format!(
        "alice, everything: {} (ecdsa-sha2-nistp384)",
        repo.fingerprint("alice")
    );
    assert!(said.contains(&number) && said.contains(&who), "{said}");
    assert_eq!(repo.cli(&["check"]).0, 0);
    // A maintainer finds the number here, and what CI has to be told.
    let (code, said) = asked(&repo, ".", "trust", &[], "");
    assert!(code == 0 && said.contains(VARIABLE), "{said}");
    assert_eq!(check_told(&repo, &number).0, 0);
    let (code, said) = check_told(&repo, "abc");
    assert!(code == 2 && said.contains("is not a SHA-256"), "{said}");
}

#[test]
fn a_change_of_the_signers_is_said_once_and_cannot_be_taken_back() {
    let repo = shared();
    assert_eq!(repo.cli(&["check"]).0, 0);
    drop_bob(&repo);
    repo.commit("drop bob");
    let gone = format!("- bob, everything: {}", repo.fingerprint("bob"));
    // An agent may be the one who reads what the hook says.
    for _ in 0..2 {
        let (_, said) = repo.cli(&["notice"]);
        assert!(said.contains(&gone), "{said}");
    }
    check_shows(&repo, 0, "WHO MAY SIGN HAS CHANGED SINCE YOU LAST LOOKED");
    let (code, said) = repo.cli(&["check"]);
    assert!(code == 0 && !said.contains("WHO MAY SIGN"), "{said}");

    // Bob takes it back, and signs again.
    let told = numbers(&repo).join("\n");
    let last = repo.report().changes.pop().unwrap().id;
    for end in ["toml", "toml.sig"] {
        fs::remove_file(repo.root().join(RECORDS).join(format!("{last}.{end}"))).unwrap();
    }
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.write("a/one.rs", "fn one() { evil() }\n");
    repo.commit("edit");
    repo.sign("bob", Kind::Audit, &["a/one.rs"]);
    assert_eq!(repo.waiting(), [""; 0]);
    check_shows(&repo, 1, "A CHANGE OF WHO MAY SIGN IS MISSING");
    let (code, said) = check_told(&repo, &told);
    assert!(code == 1 && said.contains("IS MISSING"), "{said}");
}

/// The review on a computer with the memory of `repo`.
fn remembering(repo: &Fixture) -> App {
    let app = App::new(repo.repo(), repo.report(), "HEAD");
    app.remembering(repo.memory()).unwrap()
}

#[test]
fn the_tui_asks_about_signers_it_does_not_know() {
    let repo = Fixture::audited("sha256");
    repo.write("a/one.rs", "fn one() { 1 }\n");
    repo.commit("edit");
    let mut app = remembering(&repo);
    let said = screen(&mut app);
    let number = numbers(&repo).remove(0);
    for part in ["do you know these signers?", &number, "y a maintainer"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // Looking around is fine, signing is not.
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(screen(&mut app).contains("SIGNERS NOT TRUSTED YET"));
    assert_eq!(press(&mut app, "as"), Flow::Stay);
    assert!(screen(&mut app).contains("do you know these signers?"));
    assert!(app.sign(&repo.key("alice")).is_err());
    assert_eq!(press(&mut app, "y"), Flow::Trusted);

    let mut fresh = remembering(&repo);
    fresh.resume(app);
    let said = screen(&mut fresh);
    assert!(
        !said.contains("NOT TRUSTED") && !said.contains("do you know"),
        "{said}"
    );
    // The mark was kept, so nothing has to be done again.
    assert_eq!(press(&mut fresh, "s"), Flow::Sign);
    press(&mut fresh, "St");
    assert!(screen(&mut fresh).contains(VARIABLE));
}

#[test]
fn the_tui_says_that_the_signers_were_replaced() {
    let repo = Fixture::audited("sha256");
    repo.trust();
    replace_signers(&repo, ID);
    let mut app = remembering(&repo);
    let said = screen(&mut app);
    assert!(said.contains("do not trust this"), "{said}");
    assert!(said.contains("WERE REPLACED"), "{said}");
    // No key that is pressed in passing settles this.
    assert_eq!(press(&mut app, "y\n"), Flow::Stay);
    assert!(screen(&mut app).contains("That is not the number"));
    app.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(screen(&mut app).contains("SIGNERS REPLACED"));
    let number = numbers(&repo).remove(0);
    press(&mut app, "s");
    assert_eq!(press(&mut app, &format!("{number}\n")), Flow::Trusted);
    assert!(!screen(&mut remembering(&repo)).contains("REPLACED"));
}

#[test]
fn whoever_signs_the_list_first_trusts_it_with_that() {
    let repo = Fixture::new("sha256");
    let mark_all = |app: &mut App| {
        press(app, "E.");
        for path in ["config.toml", "signers.toml", "one.rs", "two.rs"] {
            click(app, path);
            // Away from the next file, where another click would open it.
            press(app, "ag");
        }
    };
    let mut app = remembering(&repo);
    assert!(!screen(&mut app).contains("signers?"));
    mark_all(&mut app);
    assert_eq!(app.sign(&repo.key("alice")).unwrap(), 4);
    repo.commit("audit");
    let said = screen(&mut remembering(&repo));
    assert!(
        !said.contains("do you know") && !said.contains("TRUST"),
        "{said}"
    );
    assert_eq!(repo.cli(&["check"]).0, 0);

    // A change that was signed here is no news here, but it is on another computer.
    repo.write(SIGNERS, &(repo.signer("alice") + &repo.signer("bob")));
    repo.commit("add bob");
    let before = numbers(&repo).remove(0);
    let mut app = remembering(&repo);
    press(&mut app, "E.");
    click(&mut app, "signers.toml");
    let added = format!("+ bob, everything: {}", repo.fingerprint("bob"));
    assert!(screen_at(&mut app, 260).contains(&added));
    press(&mut app, "a");
    app.sign(&repo.key("alice")).unwrap();
    assert!(!screen(&mut remembering(&repo)).contains("has changed"));
    fs::write(repo.state().join(ID), before).unwrap();
    let said = screen_at(&mut remembering(&repo), 160);
    assert!(
        said.contains("who may sign has changed") && said.contains(&added),
        "{said}"
    );
    assert!(!screen(&mut remembering(&repo)).contains("has changed"));
}
