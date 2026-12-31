//! Changing one entry of the config, and what an edit of it comes to.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use toml_edit::{DocumentMut, Item, Table, TableLike};

use super::{CONFIG, Config, SIGNERS, Tier, shown_together, together};
use crate::git::Repo;
use crate::preview::{visible_line, visible_path};

/// The paths a change of tier can be about.
pub struct Paths {
    there: BTreeSet<String>,
    /// Recorded once, and not there now.
    gone: BTreeSet<String>,
}

impl Paths {
    /// What git tracks or would add, and the paths in a report, each with whether it is gone.
    pub fn new<'a>(repo: &Repo, reported: impl Iterator<Item = (&'a str, bool)>) -> Result<Self> {
        let mut there: BTreeSet<String> = repo.files()?.into_iter().collect();
        let mut gone = BTreeSet::new();
        for (path, is_gone) in reported {
            let paths = if is_gone { &mut gone } else { &mut there };
            paths.insert(path.to_owned());
        }
        there.retain(|path| !path.starts_with(".countersign/"));
        gone.retain(|path| !there.contains(path));
        Ok(Self { there, gone })
    }

    /// What is there and what is gone.
    pub fn all(&self) -> impl Iterator<Item = &str> {
        self.there.iter().chain(&self.gone).map(String::as_str)
    }

    /// `path` as `plan` takes it, with a `/` at its end when it is a folder. The whole
    /// repository is `/`.
    pub fn find(&self, path: &str) -> Option<String> {
        if path.is_empty() {
            return Some("/".to_owned());
        }
        let folder = format!("{path}/");
        if folder.starts_with(".countersign/") {
            // `plan` says why these cannot change.
            return Some(folder);
        }
        if self.there.contains(path) {
            Some(path.to_owned())
        } else if self.all().any(|known| known.starts_with(&folder)) {
            Some(folder)
        } else {
            self.gone.get(path).cloned()
        }
    }
}

/// What a line about a change is, for its color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    Text,
    Heading,
    Added,
    Removed,
}

/// Every file of `paths` that gets another tier or area when `after` takes the place of `before`.
///
/// What is no longer locked comes first, as nothing else stops anyone from missing it.
pub fn effects<'a>(
    before: &Config,
    after: &Config,
    paths: impl Iterator<Item = &'a str>,
) -> Vec<(Row, String)> {
    let paths: Vec<&str> = paths.collect();
    let tiers = |path: &&'a str| {
        let (was, is) = (before.tier(path), after.tier(path));
        (*path, (was != is).then_some((was, is)))
    };
    let tiers: Vec<_> = paths.iter().map(tiers).collect();
    let areas = |path: &&'a str| {
        let (was, is) = (before.area(path), after.area(path));
        (*path, (was != is).then_some((was, is)))
    };
    let areas: Vec<_> = paths.iter().map(areas).collect();

    let mut rows = Vec::new();
    let heading = |count: usize, what: &str| {
        let text = match count {
            1 => format!("1 file changes {what}:"),
            many => format!("{many} files change {what}:"),
        };
        (Row::Heading, text)
    };
    let mut moved = together(&tiers);
    moved.sort_by_key(|(_, _, (was, _))| *was != Tier::Locked);
    if !moved.is_empty() {
        let count = tiers.iter().filter(|(_, moved)| moved.is_some());
        rows.push(heading(count.count(), "tier"));
    }
    for (name, count, (was, is)) in moved {
        let row = if was == Tier::Locked {
            Row::Removed
        } else {
            Row::Text
        };
        let name = shown_together(&name, count);
        rows.push((row, format!("  {name}  {was} -> {is}")));
    }
    let moved = together(&areas);
    if !moved.is_empty() {
        let count = areas.iter().filter(|(_, moved)| moved.is_some());
        rows.push(heading(count.count(), "area"));
    }
    let area = |name: Option<&str>| name.map_or("none".to_owned(), visible_line);
    for (name, count, (was, is)) in moved {
        let (name, was, is) = (shown_together(&name, count), area(was), area(is));
        rows.push((Row::Text, format!("  {name}  {was} -> {is}")));
    }
    rows
}

/// An edit of a control file, to look at before it is written.
pub struct Change {
    edit: Written,
    /// What it is for or, when the file says so already, that it does.
    about: String,
    /// What comes of it.
    after: Vec<(Row, String)>,
}

/// A control file before and after an edit.
pub(crate) struct Written {
    file: &'static str,
    old: String,
    new: String,
}

impl Written {
    pub(crate) fn new(file: &'static str, old: &str, new: String) -> Self {
        let old = old.to_owned();
        Self { file, old, new }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.old == self.new
    }

    /// The exact edit, with what a terminal hides spelled out.
    pub(crate) fn rows(&self) -> Vec<(Row, String)> {
        let mut rows = vec![(Row::Heading, self.file.to_owned())];
        let diff = karet_diff::diff_text(&self.old, &self.new, &karet_diff::DiffOptions::default());
        for hunk in diff.hunks {
            let (old, new) = (hunk.old_start, hunk.new_start);
            let (olds, news) = (hunk.old_count, hunk.new_count);
            rows.push((Row::Text, format!("@@ -{old},{olds} +{new},{news} @@")));
            for line in hunk.lines {
                let (row, sign) = match line.kind {
                    karet_diff::LineKind::Context => (Row::Text, ' '),
                    karet_diff::LineKind::Add => (Row::Added, '+'),
                    karet_diff::LineKind::Remove => (Row::Removed, '-'),
                };
                rows.push((row, format!("{sign}{}", visible_line(&line.content))));
                if line.no_newline {
                    rows.push((Row::Text, "\\ No newline at end of file".to_owned()));
                }
            }
        }
        rows
    }

    /// Write the edit, unless the file is no longer the one it was made for.
    pub(crate) fn write(&self, repo: &Repo) -> Result<()> {
        let Self { file, old, new } = self;
        let path = repo.root.join(file);
        let now = std::fs::read_to_string(&path);
        if now.with_context(|| format!("could not read {file}"))? != *old {
            bail!("{file} changed in the meantime; nothing was written");
        }
        std::fs::write(&path, new).with_context(|| format!("could not write {file}"))
    }
}

impl Change {
    pub(crate) fn new(edit: Written, about: String, after: Vec<(Row, String)>) -> Self {
        Self { edit, about, after }
    }

    /// Whether the file says so already.
    pub fn is_empty(&self) -> bool {
        self.edit.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn new_text(&self) -> &str {
        &self.edit.new
    }

    /// The path of the file it is about.
    pub fn file(&self) -> &'static str {
        self.edit.file
    }

    /// The exact edit and what comes of it, with what a terminal hides spelled out.
    pub fn rows(&self) -> Vec<(Row, String)> {
        let mut rows = vec![(Row::Text, self.about.clone())];
        if !self.is_empty() {
            rows.push((Row::Text, String::new()));
            rows.extend(self.edit.rows());
            rows.push((Row::Text, String::new()));
        }
        rows.extend(self.after.iter().cloned());
        rows
    }

    /// Write the edit, unless the file is no longer the one it was made for.
    pub fn write(&self, repo: &Repo) -> Result<()> {
        self.edit.write(repo)
    }
}

/// The files in a folder that keep another tier. Beside each is how many it stands for, and the entry that
/// it has the tier from.
fn kept_rows(kept: &[(String, usize, String)]) -> Vec<(Row, String)> {
    let heading = match kept.iter().map(|(_, count, _)| count).sum() {
        0 => return Vec::new(),
        1 => "1 file here keeps another tier:".to_owned(),
        many => format!("{many} files here keep another tier:"),
    };
    let rows = kept.iter().map(|(name, count, by)| {
        let name = shown_together(name, *count);
        (Row::Text, format!("  {name}  {by}"))
    });
    std::iter::once((Row::Heading, heading))
        .chain(rows)
        .collect()
}

/// The edit of the config `text` that puts `path` in the tier `to`.
///
/// `path` is one that `Paths::find` returned. Only the entry for exactly this path is written or taken
/// out. In a folder, files that a nearer entry is about keep their tier.
pub fn plan(text: &str, paths: &Paths, path: &str, to: Tier) -> Result<Change> {
    if path.starts_with(".countersign/") {
        bail!("{CONFIG} and {SIGNERS} are always locked");
    }
    let before = Config::parse(text)?;
    let folder = path.ends_with('/').then(|| path.trim_start_matches('/'));
    // Stands for the path itself or, in a folder, for any file it may get later.
    let one = match folder {
        Some(folder) => format!("{folder}any new file"),
        None => path.to_owned(),
    };
    let mut new = text.to_owned();
    if before.tier(&one) != to {
        let mut edit = Edit::new(CONFIG, text)?;
        // Going back to what is around it leaves nothing behind.
        let around = edit.remove_entry(path).then(|| edit.text());
        let around = around.filter(|text| Config::parse(text).is_ok_and(|c| c.tier(&one) == to));
        new = match around {
            Some(text) => text,
            None => {
                let mut edit = Edit::new(CONFIG, text)?;
                edit.set_entry(path, to)?;
                edit.text()
            }
        };
    }
    let after = Config::parse(&new)?;
    if after.tier(&one) != to {
        bail!(
            "cannot set {}: its name means something else in {CONFIG}",
            visible_path(path)
        );
    }
    let there: BTreeSet<&str> = paths.there.iter().map(String::as_str).collect();
    let unused = after.unused(&there);
    if to == Tier::Locked && unused.iter().any(|rule| rule.key == path) {
        bail!(
            "cannot lock {}: no file is there. A removed file waits for a signature without an entry",
            visible_path(path)
        );
    }
    let kept = |file: &'_ str| {
        let inside = folder.is_some_and(|folder| file.starts_with(folder));
        (inside && after.tier(file) != to).then(|| after.decided_by(file))
    };
    let kept: Vec<(&str, Option<String>)> = paths.all().map(|file| (file, kept(file))).collect();
    let edit = Written::new(CONFIG, text, new);
    let shown = visible_path(path);
    let mut rows = effects(&before, &after, paths.all());
    if rows.is_empty() && !edit.is_empty() {
        let text = "No file changes tier now, but new ones here would.";
        rows.push((Row::Heading, text.to_owned()));
    }
    rows.extend(kept_rows(&together(&kept)));
    let about = if edit.is_empty() {
        format!("{shown} is {to} already.")
    } else {
        format!("Set {shown} to {to}.")
    };
    Ok(Change::new(edit, about, rows))
}

/// A control file while its entries are changed. Everything else in it stays as it is.
pub(crate) struct Edit {
    pub(crate) doc: DocumentMut,
    crlf: bool,
}

impl Edit {
    pub(crate) fn new(file: &str, text: &str) -> Result<Self> {
        let doc = text.replace("\r\n", "\n").parse();
        let edit = Self {
            doc: doc.with_context(|| format!("invalid {file}"))?,
            crlf: text.contains("\r\n"),
        };
        // Whatever the editor cannot keep would be a change that nobody asked for.
        if edit.text().trim_end() != text.trim_end() {
            bail!("{file} has a byte order mark or mixed line ends. Edit it by hand");
        }
        Ok(edit)
    }

    pub(crate) fn text(&self) -> String {
        let text = self.doc.to_string();
        if self.crlf {
            text.replace('\n', "\r\n")
        } else {
            text
        }
    }

    fn files(&mut self) -> Option<&mut dyn TableLike> {
        self.doc.get_mut("files")?.as_table_like_mut()
    }

    /// Take out the entry `key`, unless a comment about it would go too. Says whether it did.
    fn remove_entry(&mut self, key: &str) -> bool {
        let Some(files) = self.files() else {
            return false;
        };
        let Some((name, item)) = files.get_key_value(key) else {
            return false;
        };
        let before = name.leaf_decor().prefix().and_then(|raw| raw.as_str());
        let value = item.as_value().map(|value| value.decor().suffix());
        let after = value.flatten().and_then(|raw| raw.as_str());
        if [before, after]
            .into_iter()
            .flatten()
            .any(|text| text.contains('#'))
        {
            return false;
        }
        files.remove(key).is_some()
    }

    /// Give the entry `key` this tier, on a line of its own at the end when there is none.
    fn set_entry(&mut self, key: &str, tier: Tier) -> Result<()> {
        if self.doc.get("files").is_none() {
            self.doc.insert("files", Item::Table(Table::new()));
        }
        let files = self.files().context("`files` is not a table")?;
        if let Some(value) = files.get_mut(key).and_then(Item::as_value_mut) {
            let decor = value.decor().clone();
            *value = tier.to_string().into();
            *value.decor_mut() = decor;
            return Ok(());
        }
        let name: toml_edit::Key = quoted(key).parse()?;
        let item = toml_edit::value(tier.to_string());
        files.entry_format(&name).or_insert(item);
        Ok(())
    }
}

/// `key` as TOML has it, always with quotes, so that all entries look alike.
pub(crate) fn quoted(key: &str) -> String {
    let key = toml_edit::Key::new(key).display_repr().into_owned();
    if key.starts_with(['"', '\'']) {
        key
    } else {
        format!("\"{key}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: &[&str] = &[
        "a/Cargo.toml",
        "a/one.rs",
        "a/sub/two.rs",
        "b/one.rs",
        r"b/w\z.rs",
        "b/{x}*.rs",
        "top.rs",
    ];

    fn change(text: &str, path: &str, to: Tier) -> Result<Change> {
        let paths = Paths {
            there: FILES.iter().map(|path| (*path).to_owned()).collect(),
            gone: BTreeSet::from(["a/gone.rs".to_owned()]),
        };
        plan(text, &paths, path, to)
    }

    fn changed(text: &str, path: &str, to: Tier) -> String {
        change(text, path, to).unwrap().edit.new
    }

    fn refused(text: &str, path: &str, to: Tier) -> String {
        change(text, path, to).err().unwrap().to_string()
    }

    fn rows(change: &Change) -> String {
        let rows: Vec<String> = change.rows().into_iter().map(|(_, row)| row).collect();
        rows.join("\n")
    }

    #[test]
    fn every_tier_is_reached_from_every_other() {
        let tiers = [Tier::Locked, Tier::Warn, Tier::Generated, Tier::Open];
        let start = "version = 1\n\n[files]\n\"a/\" = \"locked\"\n\"b/one.rs\" = \"warn\"\n";
        let paths = [
            "/",
            "a/one.rs",
            "a/sub/",
            "b/",
            r"b/w\z.rs",
            "b/{x}*.rs",
            "top.rs",
        ];
        for path in paths {
            for from in tiers {
                for to in tiers {
                    let text = changed(start, path, from);
                    let result = change(&text, path, to).unwrap();
                    let (was, is) = (&result.edit.old, &result.edit.new);
                    let (was, is) = (Config::parse(was).unwrap(), Config::parse(is).unwrap());
                    let folder = path.ends_with('/').then(|| path.trim_start_matches('/'));
                    for file in FILES {
                        let inside = folder.map_or(*file == path, |f| file.starts_with(f));
                        let nearer =
                            inside && was.rule(file).is_some_and(|r| r.key.len() > path.len());
                        let expected = if inside && !nearer {
                            to
                        } else {
                            was.tier(file)
                        };
                        assert_eq!(is.tier(file), expected, "{path} {from} {to}: {file}");
                    }
                    assert_eq!(result.is_empty(), from == to, "{path}");
                }
            }
        }
    }

    #[test]
    fn an_edit_keeps_comments_and_layout() {
        let text = "\
# Top.
version = 1

[files] # what matters
# why one
\"a/one.rs\"  = \"warn\" # about one
'b/'        = 'locked'

[areas]
b = ['b/'] # theirs
# the end
";
        let edited = changed(text, "top.rs", Tier::Open);
        let line = "'b/'        = 'locked'\n";
        let expected = text.replace(line, &format!("{line}\"top.rs\" = \"open\"\n"));
        assert_eq!(edited, expected);
        let locked = changed(&expected, "b/one.rs", Tier::Open);
        // Going back to what the folder says takes the entry out again.
        assert_eq!(changed(&locked, "b/one.rs", Tier::Locked), expected);

        let other = changed(text, "a/one.rs", Tier::Generated);
        assert_eq!(other, text.replace("\"warn\" #", "\"generated\" #"));

        let crlf = text.replace('\n', "\r\n");
        let edited = changed(&crlf, "top.rs", Tier::Open);
        assert_eq!(edited, expected.replace('\n', "\r\n"));
        let mixed = format!("{text}\r\n");
        assert!(refused(&mixed, "b/", Tier::Warn).contains("line ends"));
    }

    #[test]
    fn an_entry_with_a_comment_stays_when_it_says_nothing_new() {
        let text =
            "version = 1\n[files]\n'a/' = 'locked'\n# do not lose this\n'a/one.rs' = 'open'\n";
        let edited = changed(text, "a/one.rs", Tier::Locked);
        assert_eq!(edited, text.replace("'open'", "\"locked\""));
    }

    #[test]
    fn files_can_be_written_in_any_way() {
        for text in [
            "version = 1\n",
            "version = 1",
            "version = 1\nfiles = { 'b/' = 'warn' }\n",
            "version = 1\nfiles.'b/' = 'warn'\n",
            "version = 1\n[files]\n",
            "version = 1\n[areas]\n",
        ] {
            let edited = changed(text, "a/", Tier::Locked);
            let config = Config::parse(&edited).unwrap();
            assert_eq!(config.tier("a/sub/two.rs"), Tier::Locked, "{edited}");
        }
    }

    #[test]
    fn a_folder_leaves_nearer_entries_alone_and_says_so() {
        let text = "version = 1\n[files]\n'**/Cargo.toml' = 'warn'";
        let said = rows(&change(text, "a/", Tier::Locked).unwrap());
        assert!(said.contains("+\"a/\" = \"locked\""), "{said}");
        assert!(said.contains("3 files change tier:"), "{said}");
        assert!(said.contains("  a/one.rs  undecided -> locked"), "{said}");
        assert!(
            said.contains("  a/sub/ (1 file)  undecided -> locked"),
            "{said}"
        );
        assert!(said.contains("1 file here keeps another tier:"), "{said}");
        assert!(
            said.contains("  a/Cargo.toml  warn by `**/Cargo.toml`"),
            "{said}"
        );
        // The name can be locked where it is, all the same.
        let edited = changed(text, "a/Cargo.toml", Tier::Locked);
        assert_eq!(
            Config::parse(&edited).unwrap().tier("a/Cargo.toml"),
            Tier::Locked
        );
    }

    #[test]
    fn what_is_no_longer_locked_comes_first() {
        let config =
            |files: &str| Config::parse(&format!("version = 1\n[files]\n{files}")).unwrap();
        let before = config("'b/' = 'locked'\n'a/' = 'open'");
        let after = config("'b/' = 'open'\n'a/' = 'warn'\n[areas]\nx = ['b/one.rs']");
        let rows = effects(&before, &after, FILES.iter().copied());
        let expected = [
            (Row::Heading, "6 files change tier:"),
            (Row::Removed, "  b/ (3 files)  locked -> open"),
            (Row::Text, "  a/ (3 files)  open -> warn"),
            (Row::Heading, "1 file changes area:"),
            (Row::Text, "  b/one.rs  none -> x"),
        ];
        assert_eq!(rows, expected.map(|(row, text)| (row, text.to_owned())));
    }

    #[test]
    fn a_file_that_is_gone_cannot_be_locked_by_an_entry() {
        let text = "version = 1\n[files]\n'a/' = 'warn'\n";
        assert!(refused(text, "a/gone.rs", Tier::Locked).contains("no file is there"));
        assert!(change(text, "a/gone.rs", Tier::Generated).is_ok());
        assert!(refused(text, CONFIG, Tier::Warn).contains("always locked"));
    }
}
