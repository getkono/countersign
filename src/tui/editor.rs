//! Opening the file under review in an editor.

use std::process::{Command, ExitStatus, Stdio};
use std::time::Instant;

use super::*;

impl App {
    /// The file to edit and the line to start at, or a message saying why there is none.
    pub(super) fn editing(&mut self) -> Option<(PathBuf, usize)> {
        let problem = match self.current() {
            None => "Select a file to edit.",
            _ if !self.is_checkout => {
                "The editor opens the checkout, and this is the review of another revision."
            }
            Some((_, file)) if file.entry.mode == SUBMODULE => "A submodule is not a file.",
            Some((_, file)) => {
                let file = self.repo.root.join(&file.entry.path);
                if file.is_file() {
                    let line = self.text().and_then(|text| text.number());
                    return Some((file, line.unwrap_or(1)));
                }
                "This file is not in the checkout."
            }
        };
        self.message = Some((AMBER, problem.to_owned()));
        None
    }
}

/// How the user edits.
pub(super) struct Editor {
    command: String,
    /// Whether the command names the file and the line itself, as `$1` and `$2`.
    is_script: bool,
}

/// `git config countersign.editor`, or else `$VISUAL` or `$EDITOR`.
pub(super) fn editor(repo: &Repo) -> Result<Editor> {
    let set = repo.line(&["config", "--get", "countersign.editor"]);
    if let Some(command) = set.ok().filter(|command| !command.is_empty()) {
        return Ok(Editor {
            command,
            is_script: true,
        });
    }
    let command = ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|editor| !editor.trim().is_empty())
        .context("set $VISUAL, $EDITOR or `git config countersign.editor` to edit from here")?;
    Ok(Editor {
        command,
        is_script: false,
    })
}

/// How long to look whether an editor starts at all.
const START: Duration = Duration::from_millis(300);

impl Editor {
    /// Whether it needs the terminal that the review is in.
    pub(super) fn takes_terminal(&self) -> bool {
        !self.is_script && !has_window(&self.command)
    }

    fn run(&self, file: &Path, line: usize) -> Command {
        let mut shell = Command::new("sh");
        // A shell reads the command, as git has it, but never the path.
        if self.is_script {
            shell.args(["-c", &self.command, "countersign"]).arg(file);
            shell.arg(line.to_string());
        } else {
            shell.args(["-c", &format!("{} \"$@\"", self.command), &self.command]);
            shell.args(arguments(&self.command, &file.to_string_lossy(), line));
        }
        shell
    }

    /// Open `file` at `line` in this terminal, and wait until the editor is done.
    pub(super) fn wait(&self, file: &Path, line: usize) -> Result<()> {
        self.check(self.run(file, line).status().context("could not run sh")?)
    }

    /// Open `file` at `line` elsewhere, and go on. An error when it ends badly at once.
    pub(super) fn open(&self, file: &Path, line: usize) -> Result<()> {
        let mut run = self.run(file, line);
        run.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // It stays when the review ends.
            run.process_group(0);
        }
        let mut child = run.spawn().context("could not run sh")?;
        let start = Instant::now();
        while start.elapsed() < START {
            if let Some(status) = child.try_wait()? {
                return self.check(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // Somebody has to wait for it, or it stays in the list of processes when it is done.
        std::thread::spawn(move || child.wait());
        Ok(())
    }

    fn check(&self, status: ExitStatus) -> Result<()> {
        if !status.success() {
            bail!("`{}` ended with {status}", visible_line(&self.command));
        }
        Ok(())
    }
}

/// The name of the program that a command runs.
fn program(command: &str) -> &str {
    let program = command.split_whitespace().next().unwrap_or_default();
    program.rsplit('/').next().unwrap_or_default()
}

/// Whether an editor opens a window of its own.
fn has_window(command: &str) -> bool {
    let known = [
        "code",
        "code-insiders",
        "codium",
        "cursor",
        "windsurf",
        "subl",
        "zed",
        "zeditor",
    ];
    known.contains(&program(command))
}

/// How an editor is told where to start. Most take what vi does.
fn arguments(editor: &str, file: &str, line: usize) -> Vec<String> {
    let place = format!("{file}:{line}");
    match program(editor) {
        "code" | "code-insiders" | "codium" | "cursor" | "windsurf" => {
            vec!["--goto".to_owned(), place]
        }
        "subl" | "zed" | "zeditor" | "hx" | "helix" => vec![place],
        _ => vec![format!("+{line}"), file.to_owned()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(command: &str, is_script: bool) -> Editor {
        Editor {
            command: command.to_owned(),
            is_script,
        }
    }

    #[test]
    fn an_editor_gets_the_file_and_the_line() {
        let folder = tempfile::tempdir().unwrap();
        // Nothing in a path is for the shell.
        let file = folder.path().join("a $(touch x) `y` '\".rs");
        std::fs::write(&file, "").unwrap();
        // An editor that writes what it was told into the last thing it was told.
        let editor = r#"sh -c 'for last; do :; done; printf "%s|" "$@" > "$last"' sh -x"#;
        with(editor, false).wait(&file, 12).unwrap();
        let told = std::fs::read_to_string(&file).unwrap();
        assert_eq!(told, format!("-x|+12|{}|", file.display()));
        with(r#"printf '%s at %s' "$1" "$2" > "$1""#, true)
            .open(&file, 7)
            .unwrap();
        let told = std::fs::read_to_string(&file).unwrap();
        assert_eq!(told, format!("{} at 7", file.display()));

        let failed = with("false", false).wait(&file, 1).unwrap_err();
        assert!(failed.to_string().contains("`false` ended with"));
        let failed = with("no-such-editor", true).open(&file, 1).unwrap_err();
        assert!(failed.to_string().contains("ended with"));
    }

    #[test]
    fn an_editor_elsewhere_is_not_waited_for() {
        let start = Instant::now();
        with("sleep 20", true).open(Path::new("a"), 1).unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn editors_that_do_not_take_what_vi_does_get_their_own() {
        assert_eq!(arguments("nvim -p", "a", 3), ["+3", "a"]);
        assert_eq!(arguments("/bin/hx", "a", 3), ["a:3"]);
        assert_eq!(arguments("code -n", "a", 3), ["--goto", "a:3"]);
        assert!(with("nvim", false).takes_terminal() && with("hx", false).takes_terminal());
        assert!(!with("/usr/bin/code -n", false).takes_terminal());
        assert!(!with("nvim", true).takes_terminal());
    }
}
