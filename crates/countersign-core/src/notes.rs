//! Notes on lines, for whoever fixes them. They stay in this clone: none is ever signed or committed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::git::Repo;
use crate::visible::{original, visible, visible_line, visible_path};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Note {
    pub path: String,
    /// The number of the line, from 1, and what it said when the note was made.
    pub line: usize,
    pub code: String,
    pub text: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Notes {
    #[serde(default)]
    note: Vec<Note>,
}

impl Note {
    /// The line the note is on now, or `None` when no line says that any more.
    pub fn find(&self, lines: &[String]) -> Option<usize> {
        let same = |number: &usize| lines.get(number - 1) == Some(&self.code);
        if same(&self.line) {
            return Some(self.line);
        }
        // Blank lines are all the same.
        let known = (1..=lines.len()).filter(|_| !self.code.trim().is_empty());
        known
            .filter(same)
            .min_by_key(|number| number.abs_diff(self.line))
    }
}

/// Every linked worktree has the same notes, so an agent can fix them in one of its own.
fn file(repo: &Repo) -> Result<PathBuf> {
    let folder = repo.line(&["rev-parse", "--git-common-dir"])?;
    Ok(repo.root.join(folder).join("countersign/notes.toml"))
}

pub fn load(repo: &Repo) -> Result<Vec<Note>> {
    let file = file(repo)?;
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("could not read {}", file.display())),
    };
    let notes: Notes = toml::from_str(&text)
        .map_err(|err| anyhow::anyhow!("{}", visible_line(err.message())))
        .with_context(|| format!("invalid notes in {}", file.display()))?;
    Ok(notes.note)
}

/// Change the notes as they are on disk now, and return them.
pub fn change(repo: &Repo, change: impl FnOnce(&mut Vec<Note>)) -> Result<Vec<Note>> {
    let mut note = load(repo)?;
    change(&mut note);
    note.sort();
    let notes = Notes { note };
    write_whole(&file(repo)?, &toml::to_string(&notes)?)?;
    Ok(notes.note)
}

/// Write all of `text` to a TOML file or nothing, should this be interrupted.
pub(crate) fn write_whole(file: &Path, text: &str) -> Result<()> {
    let write = || -> Result<()> {
        std::fs::create_dir_all(file.parent().context("no parent folder")?)?;
        let whole = file.with_extension(format!("toml.{}", std::process::id()));
        std::fs::write(&whole, text)?;
        Ok(std::fs::rename(&whole, file)?)
    };
    write().with_context(|| format!("could not write {}", file.display()))
}

/// The lines of a file, as a note has them.
fn lines(content: &[u8]) -> Vec<String> {
    let text = original(&visible(content)).0;
    text.split('\n').map(str::to_owned).collect()
}

/// Each note, with the line it is on in the working tree. Without one, its line has changed.
pub fn placed(repo: &Repo, notes: &[Note]) -> Result<Vec<(Note, Option<usize>)>> {
    let mut files = BTreeMap::new();
    for Note { path, .. } in notes {
        if !files.contains_key(path) {
            let content = repo.on_disk(path)?.unwrap_or_default();
            files.insert(path, lines(&content));
        }
    }
    let place = |note: &Note| (note.clone(), note.find(&files[&note.path]));
    Ok(notes.iter().map(place).collect())
}

/// Print every note, for a person or an agent to work through.
pub fn print(repo: &Repo) -> Result<()> {
    let notes = placed(repo, &load(repo)?)?;
    if notes.is_empty() {
        println!("No notes.");
    }
    for (note, now) in notes {
        let path = visible_path(&note.path);
        match now {
            Some(line) => println!("{path}:{line}"),
            None => println!("{path}:{}  (this line has changed since)", note.line),
        }
        println!("  code: {}", visible_line(note.code.trim()));
        println!("  note: {}\n", visible_line(&note.text));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_follows_its_line() {
        let note = |line: usize, code: &str| Note {
            path: "a".to_owned(),
            line,
            code: code.to_owned(),
            text: "b".to_owned(),
        };
        let lines = lines(b"one\n\ntwo\none\n\tone\n\xff\n");
        assert_eq!(note(1, "one").find(&lines), Some(1));
        assert_eq!(note(3, "one").find(&lines), Some(4));
        assert_eq!(note(90, "two").find(&lines), Some(3));
        assert_eq!(note(3, "\tone").find(&lines), Some(5));
        assert_eq!(note(6, "\u{fffd}").find(&lines), Some(6));
        assert_eq!(note(2, "").find(&lines), Some(2));
        assert_eq!(note(3, "").find(&lines), None);
        assert_eq!(note(1, "gone").find(&lines), None);
    }
}
