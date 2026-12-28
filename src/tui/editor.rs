//! Opening the file under review in an editor.

use std::process::Command;

use anyhow::bail;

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

/// What the user edits with.
pub(super) fn editor() -> Result<String> {
    ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|editor| !editor.trim().is_empty())
        .context("set $VISUAL or $EDITOR to open an editor from here")
}

/// Open `file` at `line`, and wait until the editor is done.
pub(super) fn edit(editor: &str, file: &Path, line: usize) -> Result<()> {
    // It may have arguments of its own, so a shell reads it, as git has it.
    let status = Command::new("sh")
        .args(["-c", &format!("{editor} \"$@\""), editor])
        .args(arguments(editor, &file.to_string_lossy(), line))
        .status()
        .context("could not run sh")?;
    if !status.success() {
        bail!("`{}` ended with {status}", visible_line(editor));
    }
    Ok(())
}

/// How an editor is told where to start. Most take what vi does.
fn arguments(editor: &str, file: &str, line: usize) -> Vec<String> {
    let program = editor.split_whitespace().next().unwrap_or_default();
    match program.rsplit('/').next().unwrap_or_default() {
        // Without `--wait` they return before anything is edited.
        "code" | "code-insiders" | "codium" | "cursor" | "windsurf" => {
            let place = format!("{file}:{line}");
            vec!["--wait".to_owned(), "--goto".to_owned(), place]
        }
        "subl" | "zed" => vec!["--wait".to_owned(), format!("{file}:{line}")],
        "hx" | "helix" => vec![format!("{file}:{line}")],
        _ => vec![format!("+{line}"), file.to_owned()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_editor_gets_the_file_and_the_line() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("a file.rs");
        std::fs::write(&file, "").unwrap();
        // An editor that writes what it was told into the last thing it was told.
        let editor = r#"sh -c 'for last; do :; done; printf "%s|" "$@" > "$last"' sh -x"#;
        edit(editor, &file, 12).unwrap();
        let told = std::fs::read_to_string(&file).unwrap();
        assert_eq!(told, format!("-x|+12|{}|", file.display()));
        let failed = edit("false", &file, 1).unwrap_err().to_string();
        assert!(failed.contains("`false` ended with"), "{failed}");
    }

    #[test]
    fn editors_that_do_not_take_what_vi_does_get_their_own() {
        assert_eq!(arguments("nvim -p", "a", 3), ["+3", "a"]);
        assert_eq!(arguments("/bin/hx", "a", 3), ["a:3"]);
        assert_eq!(arguments("code -n", "a", 3), ["--wait", "--goto", "a:3"]);
    }
}
