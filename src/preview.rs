//! The right-hand pane: the diff since the last audit, or the whole file when there was none.

use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use karet_core::{BytePos, HighlightSpan, Highlights, ThemeRole, TokenSpan};
use karet_diff::view::{DiffPalette, side_by_side_lines, unified_lines};
use karet_diff::{DiffOptions, LineKind, PreparedDiff, diff_text, side_by_side_row, unified_row};
use karet_syntax::{LayeredHighlighter, OutlineExtractor};
use karet_theme::Theme;
use karet_treesitter::{LayeredParser, ParserPool, language_id_from_path};
use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::Rect;
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span, StyledGrapheme};
use ratatui::widgets::{Paragraph, Widget};

use crate::audit::{File, State, Version};
use crate::code::{Code, Name, VARIANT};
use crate::config::{Config, Row, effects};
use crate::git::{Entry, Repo, SUBMODULE, sha256};
use crate::record::Pin;
use crate::signers::{self, Signers};
use crate::text::{Shown, Text};

static THEME: LazyLock<Theme> = LazyLock::new(Theme::dark);

enum Body {
    Note(String),
    Text(Text),
}

pub struct Preview {
    pub title: String,
    /// The names the file defines.
    pub outline: Vec<Name>,
    body: Body,
    height: usize,
    /// What is compared, when something is.
    compared: Option<Compared>,
}

/// Two versions of a file, to show them another way.
struct Compared {
    path: String,
    old: String,
    new: String,
    /// The lines of each function body.
    bodies: Vec<(usize, usize)>,
    /// What is above the file.
    first: Vec<(String, Color)>,
    is_split: bool,
}

impl Preview {
    pub fn note(title: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            outline: Vec::new(),
            body: Body::Note(note.into()),
            height: 0,
            compared: None,
        }
    }

    /// What changed in `file` since its last audit, or all of it when there was none or for `whole`.
    ///
    /// With `uncommitted`, as the working tree has it. With `against`, compared with that version instead.
    pub fn load(
        repo: &Repo,
        file: &File,
        whole_file: bool,
        uncommitted: bool,
        against: Option<&Version>,
    ) -> Self {
        let path = &file.entry.path;
        if file.gone {
            return Self::removed(repo, file);
        }
        let name = visible_path(path);
        if file.entry.mode == "160000" {
            return Self::note(name, format!("Submodule at commit {}", file.entry.blob));
        }
        // The control files may not be committed yet, so they are read from disk.
        let new = if uncommitted || path.starts_with(".countersign/") {
            match repo.on_disk(path) {
                Ok(None) => return Self::note(name, "Deleted in the checkout, and not committed."),
                Ok(Some(new)) => Ok(new),
                Err(err) => Err(err),
            }
        } else {
            repo.blob(&file.entry.blob)
        };
        let since = against.map_or("last audit".to_owned(), Version::label);
        let old = match against {
            Some(version) => Side::signed(repo, since.clone(), version.pin.as_ref())
                .map(|side| Some(side.content)),
            None => compared(file, uncommitted)
                .map(|base| repo.blob(base))
                .transpose(),
        };
        let (new, old) = match (new, old) {
            (Ok(new), Ok(old)) => (new, old),
            (Err(err), _) | (_, Err(err)) => return Self::note(name, format!("{err:#}")),
        };
        let mut mode = if file.entry.mode == "100644" {
            String::new()
        } else {
            format!("  mode {}", file.entry.mode)
        };
        if uncommitted {
            mode += "  not committed";
        }
        // Compared as bytes: a control file on disk may differ from what git made its blob ID of.
        if old.as_ref() == Some(&new) {
            let note = if against.is_some() {
                &format!("Same content as the {since}.")
            } else if uncommitted {
                "The checkout has the content of the last audit. What is committed differs."
            } else {
                "Same content as the last audit. Its mode changed, or it was removed and is back."
            };
            return Self::note(format!("{name}{mode}"), note);
        }
        if new.contains(&0) || old.as_ref().is_some_and(|old| old.contains(&0)) {
            let note = format!("Binary file, {} bytes. Blob {}", new.len(), file.entry.blob);
            return Self::note(format!("{name}{mode}"), note);
        }
        let new = visible(&new);
        let (code, _) = original(&new);
        let code = Code::parse(&mut ParserPool::new(), path, &code);
        let (bodies, mut outline) = code.map_or_else(Default::default, |code| {
            (code.bodies(), code.names(&mut OutlineExtractor::new()))
        });
        outline.retain(|name| name.kind != VARIANT);
        if let Some(old) = old.filter(|_| !whole_file) {
            let title = format!("{name}{mode}  since {since}");
            return Self {
                outline,
                ..Self::compare(title, path, visible(&old), new, bodies)
            };
        }
        let (title, lines) = match () {
            () if new.is_empty() => {
                return Self::note(format!("{name}{mode}"), "This file is empty.");
            }
            () => (format!("{name}{mode}"), whole(path, &new)),
        };
        Self {
            title,
            outline,
            body: Body::Text(Text::new(lines).foldable(bodies)),
            height: 0,
            compared: None,
        }
    }

    fn compare(
        title: String,
        path: &str,
        old: String,
        new: String,
        bodies: Vec<(usize, usize)>,
    ) -> Self {
        let lines = diff(path, &old, &new, false);
        Self {
            title,
            outline: Vec::new(),
            body: Body::Text(Text::new(lines).foldable(bodies.clone())),
            height: 0,
            compared: Some(Compared {
                path: path.to_owned(),
                old,
                new,
                bodies,
                first: Vec::new(),
                is_split: false,
            }),
        }
    }

    /// Show the two versions side by side, or as one. A file on its own stays as it is.
    pub fn split(&mut self, is_split: bool) {
        let Some(now) = &mut self.compared else {
            return;
        };
        if now.is_split == is_split {
            return;
        }
        now.is_split = is_split;
        let lines = diff(&now.path, &now.old, &now.new, is_split);
        let mut text = Text::new(lines).foldable(now.bodies.clone());
        if !now.first.is_empty() {
            text.say_first(now.first.iter().cloned());
        }
        if let Body::Text(old) = &self.body {
            text.follow(old);
        }
        self.body = Body::Text(text);
    }

    pub fn is_compared(&self) -> bool {
        self.compared.is_some()
    }

    /// The head of the function or type that goes on above the first line on the screen.
    pub fn goes_on(&self) -> Option<String> {
        let text = self.text_ref()?;
        let first = text.first_number()?;
        let around = |name: &&Name| name.line < first && first <= name.last;
        let name = self.outline.iter().rfind(around)?;
        let head = text.line(name.line)?;
        let within = name.within.as_ref();
        let within = within.map_or(String::new(), |name| visible_line(name) + " · ");
        Some(format!("{} {within}{}", name.line, head.trim()))
    }

    /// What changed in the file at `path` from `old` to `new`.
    pub fn between(path: &str, old: &Side, new: &Side) -> Self {
        let title = format!("{}  {} → {}", visible_path(path), old.about(), new.about());
        if let Some(note) = without_lines(old, new) {
            return Self::note(title, note);
        }
        let (old, new) = (visible(&old.content), visible(&new.content));
        Self::compare(title, path, old, new, Vec::new())
    }

    /// Put what is not in the file above it.
    pub fn say_first(&mut self, rows: Vec<(Row, String)>) {
        let rows = rows.into_iter().map(|(row, said)| {
            let color = match row {
                Row::Removed => crate::tui::RED,
                Row::Added => crate::tui::GREEN,
                Row::Heading => crate::tui::ACCENT,
                Row::Text => crate::tui::PEACH,
            };
            (said, color)
        });
        let rows: Vec<(String, Color)> = rows.collect();
        if let Body::Text(text) = &mut self.body
            && !rows.is_empty()
        {
            text.say_first(rows.iter().cloned());
            if let Some(compared) = &mut self.compared {
                compared.first.splice(0..0, rows);
            }
        }
    }

    /// What was last recorded at a path that is gone, as lines taken out.
    fn removed(repo: &Repo, file: &File) -> Self {
        let Entry {
            path, mode, blob, ..
        } = &file.entry;
        let title = format!("{}  mode {mode}  removed", visible_path(path));
        if mode == "160000" {
            return Self::note(title, format!("Removed submodule at commit {blob}"));
        }
        let old = match repo.blob(blob) {
            Ok(old) => old,
            Err(err) => return Self::note(title, format!("{err:#}")),
        };
        if old.is_empty() {
            return Self::note(title, "The removed file was empty.");
        }
        if old.contains(&0) {
            let note = format!("Removed binary file, {} bytes. Blob {blob}", old.len());
            return Self::note(title, note);
        }
        let old = visible(&old);
        Self {
            title,
            outline: Vec::new(),
            body: Body::Text(Text::new(diff(path, &old, "", false))),
            height: 0,
            compared: None,
        }
    }

    /// The lines, unless this is a note.
    pub fn text(&mut self) -> Option<&mut Text> {
        match &mut self.body {
            Body::Note(_) => None,
            Body::Text(text) => Some(text),
        }
    }

    pub fn text_ref(&self) -> Option<&Text> {
        match &self.body {
            Body::Note(_) => None,
            Body::Text(text) => Some(text),
        }
    }

    /// The rows a page moves by, with one left to read on from.
    pub fn page(&self) -> isize {
        self.height.saturating_sub(1).max(1) as isize
    }

    /// Draw it, and with `reading` where the reader is.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, reading: bool) {
        self.height = area.height.into();
        match &mut self.body {
            Body::Note(note) => Paragraph::new(note.as_str())
                .wrap(ratatui::widgets::Wrap { trim: false })
                .render(area, buf),
            Body::Text(text) => text.render(area, buf, reading),
        }
    }
}

/// One version of a file, to compare with another.
pub struct Side {
    /// Which version it is, in words for the screen.
    label: String,
    /// `None` when there is no file.
    mode: Option<String>,
    blob: String,
    /// Empty for a submodule, which is only its commit ID.
    content: Vec<u8>,
}

impl Side {
    /// What a record says was at a path, or that nothing was.
    ///
    /// It is an error when what this clone has is not what was signed.
    pub fn signed(repo: &Repo, label: String, pin: Option<&Pin>) -> Result<Self> {
        let Some(pin) = pin else {
            return Ok(Self::none(label));
        };
        let mut content = Vec::new();
        if pin.mode != SUBMODULE {
            content = repo.blob(&pin.blob)?;
            if pin.sha256 != Some(sha256(&content)) {
                bail!(
                    "blob {} cannot be shown to be what was signed ({label})",
                    visible_line(&pin.blob)
                );
            }
        }
        Ok(Self {
            label,
            mode: Some(pin.mode.clone()),
            blob: pin.blob.clone(),
            content,
        })
    }

    /// What `check` looks at: what `commit` has or, for a control file, the checkout.
    pub fn now(repo: &Repo, commit: &str, path: &str) -> Result<Self> {
        if path.starts_with(".countersign/") {
            let label = "now, in the checkout".to_owned();
            return Ok(match repo.worktree_entry(path)? {
                None => Self::none(label),
                Some(entry) => Self {
                    label,
                    mode: Some(entry.mode),
                    blob: entry.blob,
                    content: repo.on_disk(path)?.unwrap_or_default(),
                },
            });
        }
        let label = format!("now, in commit {}", &commit[..commit.len().min(9)]);
        let mut entries = repo.entries(commit)?.into_iter();
        Ok(match entries.find(|entry| entry.path == path) {
            None => Self::none(label),
            Some(entry) => Self {
                label,
                content: match &*entry.mode {
                    SUBMODULE => Vec::new(),
                    _ => repo.blob(&entry.blob)?,
                },
                mode: Some(entry.mode),
                blob: entry.blob,
            },
        })
    }

    fn none(label: String) -> Self {
        Self {
            label,
            mode: None,
            blob: String::new(),
            content: Vec::new(),
        }
    }

    pub fn differs(&self, other: &Self) -> bool {
        self.mode != other.mode || self.content != other.content || self.is_other_commit(other)
    }

    /// What the config on this side does to each of `paths` that the one on the `old` side did not.
    pub fn effects_since<'a>(
        &self,
        old: &Self,
        paths: impl Iterator<Item = &'a str>,
    ) -> Vec<(Row, String)> {
        config_effects(
            old.mode.as_ref().map(|_| &old.content[..]),
            &self.content,
            paths,
        )
    }

    fn is_submodule(&self) -> bool {
        self.mode.as_deref() == Some(SUBMODULE)
    }

    fn is_other_commit(&self, other: &Self) -> bool {
        self.is_submodule() && other.is_submodule() && self.blob != other.blob
    }

    /// What it is, with what no line of the content says.
    fn about(&self) -> String {
        let mode = self.mode.as_ref();
        let mode = mode.map_or("no file".to_owned(), |mode| {
            format!("mode {}", visible_line(mode))
        });
        let commit = if self.is_submodule() {
            format!(", submodule at commit {}", visible_line(&self.blob))
        } else {
            String::new()
        };
        format!("{}: {mode}{commit}", self.label)
    }
}

/// What a config does to each of `paths` that the `old` one, when there is one, did not.
pub fn config_effects<'a>(
    old: Option<&[u8]>,
    new: &[u8],
    paths: impl Iterator<Item = &'a str>,
) -> Vec<(Row, String)> {
    let read = |text: &[u8]| Config::parse(std::str::from_utf8(text)?);
    let old = old.map_or_else(|| Ok(Config::default()), read);
    match old.and_then(|old| Ok((old, read(new)?))) {
        Ok((old, new)) => {
            let rows = effects(&old, &new, paths);
            if rows.is_empty() {
                return vec![(Row::Heading, "No file changes tier or area.".to_owned())];
            }
            rows
        }
        Err(err) => {
            let text = format!("Cannot tell which files change tier: {err:#}");
            vec![(Row::Removed, text)]
        }
    }
}

/// What a list of signers lets each key do that the `old` one, when there is one, did not. The list has whole
/// keys, and people compare fingerprints.
pub fn signer_effects(old: Option<&[u8]>, new: &[u8]) -> Vec<(Row, String)> {
    let read = |text: &[u8]| Signers::parse(std::str::from_utf8(text)?);
    let old = old.map_or_else(|| Ok(Signers::default()), read);
    match old.and_then(|old| Ok(signers::effects(&old, &read(new)?))) {
        Ok(rows) if rows.is_empty() => {
            vec![(Row::Heading, "Nobody gains or loses anything.".to_owned())]
        }
        Ok(rows) => rows,
        Err(err) => {
            let text = format!("Cannot tell who may sign: {err:#}");
            vec![(Row::Removed, text)]
        }
    }
}

/// What to say about two versions that have no lines to compare.
fn without_lines(old: &Side, new: &Side) -> Option<String> {
    if !old.differs(new) {
        return Some("Both are the same.".to_owned());
    }
    if old.is_submodule() || new.is_submodule() {
        return Some("A submodule has its files in another repository.".to_owned());
    }
    if old.content == new.content {
        return Some("The content is the same.".to_owned());
    }
    let binary = old.content.contains(&0) || new.content.contains(&0);
    binary.then(|| {
        let (old, new) = (old.content.len(), new.content.len());
        format!("Binary, {old} bytes before and {new} bytes after.")
    })
}

/// What changed in the file at `path` from `old` to `new`, as text.
///
/// Every line of the file has a marker before it, so none can pass for a line about the file.
pub fn difference(path: &str, old: &Side, new: &Side) -> Vec<String> {
    let mut rows = vec![
        visible_path(path),
        format!("--- {}", old.about()),
        format!("+++ {}", new.about()),
    ];
    if let Some(note) = without_lines(old, new) {
        rows.push(note);
        return rows;
    }
    let options = DiffOptions::default();
    let found = diff_text(&visible(&old.content), &visible(&new.content), &options);
    for hunk in &found.hunks {
        rows.push(format!(
            "@@ -{},{} +{},{} @@",
            hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
        ));
        rows.extend(hunk.lines.iter().map(|line| {
            let marker = match line.kind {
                LineKind::Context => ' ',
                LineKind::Add => '+',
                LineKind::Remove => '-',
            };
            format!("{marker}{}", line.content)
        }));
    }
    rows
}

/// The blob that `file` is shown against.
///
/// Changes that are not committed are shown against the audit even when what is committed has one.
pub fn compared(file: &File, uncommitted: bool) -> Option<&str> {
    let audited = uncommitted && matches!(file.state, State::Audited { .. });
    file.base().or(audited.then_some(&file.entry.blob))
}

/// Break `line` into rows of at most `width` cells, keeping its colors.
///
/// Rows after the first start at column `text`, so what the line says cannot pass for the numbers and
/// marker of another. In a pane too narrow for that they keep three cells, enough for any character. A
/// cluster of characters too wide for a row is broken too, as the screen would drop all of it.
///
/// A wide character can leave cells empty at the end of the row before it. Each has a `GAP` in it, so
/// that it cannot pass for a space.
pub fn wrap(line: &Line<'_>, text: usize, width: u16) -> Vec<Line<'static>> {
    let width = usize::from(width);
    let indent = text.min(width.saturating_sub(3));
    let mut start = 0;
    let mut rows = vec![Vec::new()];
    let mut used = 0;
    // The screen's own measure, but it counts in 16 bits and a cluster has no limit.
    let cells = |text: &str| Span::raw(text).width().max(text.cell_width().into());
    for StyledGrapheme { symbol, style } in line.styled_graphemes(Style::default()) {
        let too_wide = cells(symbol) > width - indent;
        for part in symbol.split_inclusive(|_| too_wide) {
            if used + cells(part) > width && used > start {
                if let Some(row) = rows.last_mut() {
                    let gap = width.saturating_sub(used);
                    row.push(GAP.to_string().repeat(gap).fg(crate::tui::MUTED));
                }
                start = indent;
                rows.push(vec![Span::raw(" ".repeat(indent))]);
                used = indent;
            }
            used += cells(part);
            if let Some(row) = rows.last_mut() {
                row.push(Span::styled(part.to_owned(), style));
            }
        }
    }
    rows.into_iter()
        .map(|row| Line::from(row).style(line.style))
        .collect()
}

/// Spell out what a terminal hides, so nothing in the file can go unseen.
///
/// Two different contents never come out the same. Every stand-in starts with `⟨`, `⇥` or `␍`, and
/// where the file itself has one of those, or a `GAP`, it is spelled out too.
pub fn visible(content: impl AsRef<[u8]>) -> String {
    let content = content.as_ref();
    let mut out = String::with_capacity(content.len());
    for chunk in content.utf8_chunks() {
        let text = chunk.valid();
        let mut word_end = 0;
        let mut ascii_word = false;
        let mut spaces_end = 0;
        let mut ends_line = false;
        for (index, c) in text.char_indices() {
            if index >= word_end {
                let rest = &text[index..];
                let word = &rest[..rest.find(|c| !in_word(c)).unwrap_or(rest.len())];
                word_end = index + word.len();
                ascii_word = word.contains(|c: char| c.is_ascii_alphabetic());
            }
            if c == ' ' && index >= spaces_end {
                let after = text[index..].trim_start_matches(' ');
                spaces_end = text.len() - after.len();
                ends_line = after.starts_with('\n');
            }
            match c {
                '\n' => out.push(c),
                '\t' => out.push_str("⇥   "),
                '\r' if text[index + 1..].starts_with('\n') => out.push('␍'),
                ' ' if ends_line => out.push_str("⟨U+0020⟩"),
                _ if is_stand_in(c) || is_hidden(c) || ascii_word && LOOKALIKES.contains(c) => {
                    out.push_str(&format!("⟨U+{:04X}⟩", c as u32));
                }
                _ => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("⟨{byte:02X}⟩"));
        }
    }
    if !content.is_empty() && !content.ends_with(b"\n") {
        out.push_str("⟨no newline⟩");
    }
    out
}

/// Spell out what a terminal hides in `text`, as `visible` does, but on one line: a line break is
/// spelled out too.
///
/// Only for the screen: what is signed and compared has the text as it is.
pub fn visible_line(text: &str) -> String {
    let mut shown = visible(format!("{text}\n"));
    shown.pop();
    shown.replace('\n', "⟨U+000A⟩")
}

/// Spell out what a terminal hides in a path, each name in it as `visible_line` does.
pub fn visible_path(path: &str) -> String {
    path.split('/')
        .map(visible_line)
        .collect::<Vec<_>>()
        .join("/")
}

/// Cyrillic and Greek letters drawn like an ASCII one. In a word that has ASCII letters too, they are
/// spelled out.
const LOOKALIKES: &str = "АВЕЅІЈКМНОРСТУХѴҮӀԌԚԜаеорсухѕіјѵүһӏԁԛԝΑΒΕΖΗΙΚΜΝΟΡΤΥΧϹͿονϲϳ";

pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// What stands in a cell left empty at the end of a row, where its line goes on in the next.
pub const GAP: char = '↴';

/// Whether the preview writes `c` for something else.
fn is_stand_in(c: char) -> bool {
    matches!(c, '⟨' | '⇥' | '␍' | GAP)
}

/// Whether a terminal would show nothing for `c`, a blank, or no shape of its own.
fn is_hidden(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    c.is_control()
        || matches!(c,
            // Default_Ignorable_Code_Point, which has the "Trojan Source" characters in it.
            '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
            // Letters and symbols that are blank.
            | '\u{2800}'
            | '\u{fffc}'
            | '\u{13441}'..='\u{13442}'
            | '\u{1d159}'
            // Format controls that only act on the text around them.
            | '\u{70f}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{13430}'..='\u{13440}'
            // Private use: whatever the font makes of it, often nothing.
            | '\u{e000}'..='\u{f8ff}'
            | '\u{f0000}'..='\u{10ffff}')
        // Every space and line separator but the ASCII ones.
        || c.is_whitespace()
        // What takes no cell is dropped on the way to the screen, unless it joins what is before it.
        || Span::raw(c.encode_utf8(&mut [0; 4]) as &str).width() == 0
}

/// Highlight what `visible` made, by what the file itself says: a grammar takes `⇥` for a word.
fn highlight(path: &str, shown: &str) -> Highlights {
    let Some(language) = language_id_from_path(Path::new(path)) else {
        return Highlights::default();
    };
    let (text, moves) = original(shown);
    let Ok(tree) = LayeredParser::new().parse(language, &text) else {
        return Highlights::default();
    };
    let place = |at: BytePos| BytePos(shown_at(&moves, at.0));
    let spans = LayeredHighlighter::new().highlight(&tree, &text);
    let spans = spans.all().iter().map(|found| HighlightSpan {
        span: karet_core::Span::new(place(found.span.start), place(found.span.end)),
        ..*found
    });
    Highlights::from_sorted_spans(spans.collect())
}

/// Where the text that `original` made has `at`, in what it was made from.
pub fn shown_at(moves: &[(usize, usize)], at: usize) -> usize {
    let after = moves.partition_point(|(from, _)| *from <= at);
    let (from, to) = after.checked_sub(1).map_or((0, 0), |last| moves[last]);
    to + at - from
}

/// Undo `visible`, with U+FFFD for each byte that is not UTF-8.
///
/// Beside the text is where it picks up again after each stand-in: its offset there, and in `shown`.
pub fn original(shown: &str) -> (String, Vec<(usize, usize)>) {
    let mut text = String::with_capacity(shown.len());
    let mut moves = Vec::new();
    let mut rest = shown;
    while let Some(at) = rest.find(is_stand_in) {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("⇥   ") {
            text.push('\t');
            rest = after;
        } else if let Some(after) = rest.strip_prefix('␍') {
            text.push('\r');
            rest = after;
        } else if let Some((name, after)) = rest.split_once('⟩') {
            if name == "⟨no newline" {
                return (text, moves);
            }
            let code = name.strip_prefix("⟨U+");
            let c = code.and_then(|code| char::from_u32(u32::from_str_radix(code, 16).ok()?));
            text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = after;
        } else {
            break;
        }
        moves.push((text.len(), shown.len() - rest.len()));
    }
    text.push_str(rest);
    (text, moves)
}

fn tokens(path: &str, text: &str) -> Vec<Vec<TokenSpan>> {
    let highlights = highlight(path, text);
    let mut spans = highlights.all().iter().peekable();
    let mut start = 0;
    text.split_inclusive('\n')
        .map(|line| {
            let end = start + line.trim_end_matches('\n').len();
            let mut row = Vec::new();
            while let Some(found) = spans.peek() {
                let (from, to) = (found.span.start.0, found.span.end.0);
                if from >= end {
                    break;
                }
                if to > start {
                    row.push(TokenSpan {
                        start: from.max(start) - start,
                        end: to.min(end) - start,
                        token: found.token,
                    });
                }
                if to > end {
                    break;
                }
                spans.next();
            }
            start += line.len();
            row
        })
        .collect()
}

/// The lines of a file with their numbers.
fn whole(path: &str, text: &str) -> Vec<Shown> {
    let digits = text.split_inclusive('\n').count().to_string().len();
    let plain = THEME.role(ThemeRole::Foreground).to_ratatui();
    let lines = text.split_inclusive('\n').zip(tokens(path, text));
    lines
        .enumerate()
        .map(|(index, (line, tokens))| {
            let line = line.trim_end_matches('\n');
            let number = format!(" {:>digits$}  ", index + 1);
            let start = number.len();
            let mut spans = vec![number.fg(crate::tui::MUTED)];
            let mut at = 0;
            for token in tokens {
                let from = token.start.max(at);
                if token.end > from {
                    spans.push(line[at..from].to_owned().fg(plain));
                    let color = THEME.color(token.token).to_ratatui();
                    spans.push(line[from..token.end].to_owned().fg(color));
                    at = token.end;
                }
            }
            spans.push(line[at..].to_owned().fg(plain));
            Shown {
                line: Line::from(spans),
                text: start,
                number: Some(index + 1),
                changed: false,
                beside: None,
            }
        })
        .collect()
}

/// All lines of a file and those taken out of it, with the ones that did not change in grey. The old lines
/// are beside the new ones when it `is_split`, and otherwise between them.
fn diff(path: &str, old: &str, new: &str, is_split: bool) -> Vec<Shown> {
    let options = DiffOptions {
        context_lines: old.lines().count().max(new.lines().count()),
        path_hint: Some(path.to_owned()),
        ..DiffOptions::default()
    };
    let prepared = PreparedDiff::new(
        diff_text(old, new, &options),
        tokens(path, old),
        tokens(path, new),
    );
    let role = |role| THEME.role(role).to_ratatui();
    let palette = DiffPalette {
        foreground: role(ThemeRole::Foreground),
        added_bg: Color::Rgb(30, 50, 38),
        added_emphasis_bg: Color::Rgb(44, 88, 58),
        removed_bg: Color::Rgb(58, 32, 40),
        removed_emphasis_bg: Color::Rgb(104, 46, 60),
        plain_emphasis_bg: Color::Rgb(49, 50, 68),
        add_marker: crate::tui::GREEN,
        remove_marker: crate::tui::RED,
        gutter: crate::tui::MUTED,
        header: crate::tui::ACCENT,
        dim: crate::tui::MUTED,
        token_fg: &|token| THEME.color(token).to_ratatui(),
    };
    let grey = |line: &mut Line| {
        let spans = line.spans.iter_mut();
        spans.for_each(|span| span.style = Style::new().fg(crate::tui::MUTED));
    };
    if is_split {
        let (before, after) = side_by_side_lines(&prepared, &palette);
        let rows = before.into_iter().zip(after).enumerate();
        return rows
            .filter_map(|(row, (mut before, mut after))| {
                let (was, is) = side_by_side_row(&prepared, row);
                let gutter = |side: &Option<karet_diff::RowContent>| {
                    side.as_ref().map(|side| usize::from(side.gutter_width))
                };
                let (from, to) = (gutter(&was), gutter(&is));
                let either = from.or(to)?;
                let changed = after.style.bg.is_some() || before.style.bg.is_some();
                if !changed {
                    grey(&mut before);
                    grey(&mut after);
                }
                let number = to.and_then(|to| after.to_string().get(..to)?.trim().parse().ok());
                // Where one side has nothing, it has no number either.
                let blank = || Line::from(" ".repeat(either));
                Some(Shown {
                    line: if to.is_some() { after } else { blank() },
                    text: to.unwrap_or(either),
                    number,
                    changed,
                    beside: Some((
                        if from.is_some() { before } else { blank() },
                        from.unwrap_or(either),
                    )),
                })
            })
            .collect();
    }
    let lines = unified_lines(&prepared, &palette);
    // The headers of the diff have no text of the file. With all of it here they say nothing.
    let texts = lines
        .into_iter()
        .enumerate()
        .filter_map(|(row, line)| Some((unified_row(&prepared, row)?.gutter_width, line)));
    let hunks = prepared.diff().hunks.iter();
    texts
        .zip(hunks.flat_map(|hunk| &hunk.lines))
        .map(|((text, mut line), about)| {
            let changed = about.kind != LineKind::Context;
            if !changed {
                grey(&mut line);
            }
            Shown {
                line,
                text: text.into(),
                number: about.new_lineno.map(|number| number as usize),
                changed,
                beside: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use karet_core::TokenId;

    use super::*;

    #[test]
    fn hidden_characters_are_spelled_out() {
        assert_eq!(
            visible("a\u{202e}b\u{1b}[0m\u{200b}\n"),
            "a⟨U+202E⟩b⟨U+001B⟩[0m⟨U+200B⟩\n"
        );
        assert_eq!(visible("\tx\r\n"), "⇥   x␍\n");
        assert_eq!(visible("naïve 行数\n"), "naïve 行数\n");
    }

    #[test]
    fn blank_characters_are_spelled_out() {
        let blank = "\u{a0}\u{115f}\u{1160}\u{2003}\u{2800}\u{3000}\u{3164}\u{ffa0}\u{e000}";
        for c in blank.chars() {
            assert_eq!(
                visible(format!("a{c}b\n")),
                format!("a⟨U+{:04X}⟩b\n", c as u32)
            );
        }
        // Composed and not, the same letter to look at.
        assert_eq!(visible("\u{e9} e\u{301}\n"), "\u{e9} e⟨U+0301⟩\n");
    }

    #[test]
    fn format_controls_without_a_shape_are_spelled_out() {
        for c in "\u{70f}"
            .chars()
            .chain('\u{fff9}'..='\u{fffb}')
            .chain('\u{13430}'..='\u{13442}')
        {
            assert_eq!(visible(format!("{c}\n")), format!("⟨U+{:04X}⟩\n", c as u32));
        }
        // These are drawn, though Unicode has them as format controls too.
        assert_eq!(visible("\u{600}\u{6dd}\n"), "\u{600}\u{6dd}\n");
    }

    #[test]
    fn letters_that_pass_for_ascii_are_spelled_out_among_ascii_ones() {
        assert_eq!(visible("is_\u{430}dmin()\n"), "is_⟨U+0430⟩dmin()\n");
        assert_eq!(visible("\u{39f}K \u{440}ay\n"), "⟨U+039F⟩K ⟨U+0440⟩ay\n");
        assert_eq!(
            visible("\u{4c0}f is_\u{4af} \u{474}ec \u{475}ec\n"),
            "⟨U+04C0⟩f is_⟨U+04AF⟩ ⟨U+0474⟩ec ⟨U+0475⟩ec\n"
        );
        let plain = "// просто текст, not а word; Δx = 2а\n";
        assert_eq!(visible(plain), plain);
    }

    #[test]
    fn every_character_takes_room_on_screen() {
        for c in ('\0'..=char::MAX).filter(|c| *c != '\n') {
            let shown = visible(format!("{c}\n"));
            let shown = shown.trim_end_matches('\n');
            assert!(Span::raw(shown).width() > 0, "{c:?}");
            assert!(c == ' ' || !shown.trim().is_empty(), "{c:?}");
        }
    }

    #[test]
    fn bytes_that_are_not_utf8_are_spelled_out_one_by_one() {
        assert_eq!(visible(b"a\xff\xfeb\n"), "a⟨FF⟩⟨FE⟩b\n");
        // The start of a longer character, cut short.
        assert_eq!(visible(b"\xe2\x9f\n"), "⟨E2⟩⟨9F⟩\n");
        assert_eq!(visible("\u{fffd}\n"), "\u{fffd}\n");
    }

    #[test]
    fn stand_ins_in_the_file_are_spelled_out() {
        assert_eq!(visible("⇥   ␍\n"), "⟨U+21E5⟩   ⟨U+240D⟩\n");
        assert_eq!(visible("⟨FF⟩\n"), "⟨U+27E8⟩FF⟩\n");
        assert_eq!(visible("↴\n"), "⟨U+21B4⟩\n");
    }

    #[test]
    fn spaces_that_end_a_line_are_spelled_out() {
        assert_eq!(visible(" a b  \n"), " a b⟨U+0020⟩⟨U+0020⟩\n");
        assert_eq!(visible(" \n\t \n"), "⟨U+0020⟩\n⇥   ⟨U+0020⟩\n");
        // Something to see comes after these already.
        assert_eq!(visible("a \r\nb "), "a ␍\nb ⟨no newline⟩");
    }

    #[test]
    fn a_missing_last_newline_is_spelled_out() {
        assert_eq!(visible("a"), "a⟨no newline⟩");
        assert_eq!(visible("a\n"), "a\n");
        assert_eq!(visible(""), "");
    }

    /// Every way to put up to four of these pieces together.
    #[test]
    fn different_contents_are_never_shown_the_same() {
        let pieces: [&[u8]; 21] = [
            b"a",
            b" ",
            b"\t",
            b"\r",
            b"\n",
            b"\xff",
            b"\xfe",
            b"\xe2",
            b"\x9f",
            b"\xa8",
            "⟨".as_bytes(),
            "⟩".as_bytes(),
            "⇥".as_bytes(),
            "␍".as_bytes(),
            "⇥   ".as_bytes(),
            "⟨FF⟩".as_bytes(),
            "⟨U+000D⟩".as_bytes(),
            "⟨no newline⟩".as_bytes(),
            "\u{200b}".as_bytes(),
            "\u{fffd}".as_bytes(),
            "\u{430}".as_bytes(),
        ];
        let mut shown: HashMap<String, Vec<u8>> = HashMap::new();
        let mut contents = vec![Vec::new()];
        for _ in 0..4 {
            contents = contents
                .iter()
                .flat_map(|content| pieces.map(|piece| [content, piece].concat()))
                .collect();
            for content in &contents {
                let first = shown
                    .entry(visible(content))
                    .or_insert_with(|| content.clone());
                assert_eq!(first, content);
                let lossy: String = content
                    .utf8_chunks()
                    .flat_map(|chunk| {
                        let invalid = chunk.invalid().iter().map(|_| '\u{fffd}');
                        chunk.valid().chars().chain(invalid)
                    })
                    .collect();
                assert_eq!(original(&visible(content)).0, lossy);
            }
        }
    }

    #[test]
    fn hidden_characters_in_a_path_are_spelled_out() {
        for (path, shown) in [
            ("a/naïve 行.rs", "a/naïve 行.rs"),
            ("a/one\u{200b}.rs", "a/one⟨U+200B⟩.rs"),
            ("a\u{202e}/\u{1b}[0m.rs", "a⟨U+202E⟩/⟨U+001B⟩[0m.rs"),
            ("a/\u{43e}ne.rs", "a/⟨U+043E⟩ne.rs"),
            ("a /b ", "a⟨U+0020⟩/b⟨U+0020⟩"),
            ("a\nb\n/c", "a⟨U+000A⟩b⟨U+000A⟩/c"),
            // A folder, as the tree has it.
            ("a/b/", "a/b/"),
        ] {
            assert_eq!(visible_path(path), shown);
        }
    }

    #[test]
    fn different_paths_are_never_shown_the_same() {
        let pieces = [
            "a",
            " ",
            "\t",
            "\r",
            "\n",
            "/",
            "⟨",
            "⇥",
            "␍",
            "⇥   ",
            "⟨U+000A⟩",
            "\u{200b}",
        ];
        let mut shown: HashMap<String, String> = HashMap::new();
        let mut paths = vec![String::new()];
        for _ in 0..4 {
            paths = paths
                .iter()
                .flat_map(|path| pieces.map(|piece| format!("{path}{piece}")))
                .collect();
            for path in &paths {
                let seen = visible_path(path);
                assert!(!seen.contains('\n'), "{path:?}");
                assert_eq!(shown.entry(seen).or_insert_with(|| path.clone()), path);
            }
        }
    }

    #[test]
    fn wrapping_loses_nothing() {
        let line = Line::from(vec![Span::raw("ab"), Span::raw("行c"), Span::raw("def")]);
        let rows: Vec<String> = wrap(&line, 0, 3).iter().map(Line::to_string).collect();
        assert_eq!(rows, ["ab↴", "行c", "def"]);
        assert_eq!(wrap(&Line::default(), 0, 3).len(), 1);
    }

    #[test]
    fn every_cell_a_wide_character_leaves_empty_is_marked() {
        // It takes three cells, and finds two.
        let rows = wrap(&Line::from("ab\u{17d8}c"), 0, 4);
        let rows: Vec<String> = rows.iter().map(Line::to_string).collect();
        assert_eq!(rows, ["ab↴↴", "\u{17d8}c"]);
    }

    /// Every way to put up to six of these pieces together, as rows on the screen.
    #[test]
    fn different_paths_are_never_wrapped_the_same() {
        // They take one, one, two, three and one cells.
        let pieces = ["a", " ", "行", "\u{17d8}", "↴"];
        for width in [3, 4, 5] {
            let mut shown: HashMap<Vec<String>, String> = HashMap::new();
            let mut paths = vec![String::new()];
            for _ in 0..6 {
                paths = paths
                    .iter()
                    .flat_map(|path| pieces.map(|piece| format!("{path}{piece}")))
                    .collect();
                for path in &paths {
                    let rows = wrap(&Line::from(visible_path(path)), 0, width);
                    // Blank cells at the end of a row look like the rest of the pane.
                    let seen = rows.iter().map(|row| row.to_string().trim_end().to_owned());
                    let first = shown.entry(seen.collect()).or_insert_with(|| path.clone());
                    assert_eq!(first, path, "{width}");
                }
            }
        }
    }

    /// The rows of a whole file, without the line numbers, as they are on the screen.
    fn whole_file(content: &str, width: u16, height: u16, scroll: isize) -> Vec<String> {
        let mut preview = Preview {
            title: String::new(),
            outline: Vec::new(),
            body: Body::Text(Text::new(whole("a.txt", &visible(content)))),
            height: 0,
            compared: None,
        };
        // Away from the corner of the screen, as in the review.
        let area = Rect::new(2, 1, width + 4, height);
        let mut buf = Buffer::empty(Rect::new(0, 0, width + 8, height + 2));
        preview.render(area, &mut buf, false);
        preview.text().unwrap().scroll(scroll);
        preview.render(area, &mut buf, false);
        let mut rows = Vec::new();
        for y in area.top()..area.bottom() {
            let mut row = String::new();
            let mut x = area.left() + 4;
            while x < area.right() {
                row += buf[(x, y)].symbol();
                x += buf[(x, y)].symbol().cell_width().max(1);
            }
            assert_eq!(buf[(area.right(), y)].symbol(), " ");
            rows.push(row.trim_end().to_owned());
        }
        rows
    }

    #[test]
    fn a_row_of_a_whole_file_is_marked_where_it_ends_early() {
        let start = "x".repeat(16);
        let shown = |text: &str| whole_file(text, 17, 3, 0);
        let wide = format!("{start}漢b\n");
        assert_eq!(shown(&wide), [format!("{start}↴"), "漢b".into(), "".into()]);
        let space = format!("{start} 漢b\n");
        assert_eq!(shown(&space), [start, "漢b".into(), "".into()]);
        // Where the rest is below the pane, and where the row before is above it.
        assert_eq!(whole_file("abcde漢\n", 6, 1, 0), ["abcde↴"]);
        assert_eq!(whole_file("abcdef漢ghi漢\n", 6, 1, 1), ["漢ghi↴"]);
        // A row that is full, or the last of its line, has none.
        assert_eq!(whole_file("abcdef\nab\n", 6, 3, 0), ["abcdef", "ab", ""]);
        assert_eq!(
            whole_file("abcd\u{1100}가e\n", 6, 2, 0),
            ["abcd↴↴", "\u{1100}가e"]
        );
        // Nor has one filled by a wide character that the one after joins.
        for joined in ["👍🏽", "🇫🇷"] {
            assert_eq!(
                whole_file(&format!("abcd{joined}e\n"), 6, 2, 0),
                [format!("abcd{joined}"), "e".into()]
            );
        }
    }

    /// Every way to put up to five of these pieces together, as rows on the screen.
    #[test]
    fn different_files_are_never_wrapped_the_same() {
        let pieces = ["a", " ", "行", "\u{17d8}"];
        for width in [4, 5] {
            let mut shown: HashMap<Vec<String>, String> = HashMap::new();
            let mut files = vec![String::new()];
            for _ in 0..5 {
                files = files
                    .iter()
                    .flat_map(|file| pieces.map(|piece| format!("{file}{piece}")))
                    .collect();
                for file in &files {
                    // The `.` keeps a space from the end of the line, where it is spelled out.
                    let rows = whole_file(&format!("{file}.\n"), width, 8, 0);
                    let first = shown.entry(rows).or_insert_with(|| file.clone());
                    assert_eq!(first, file, "{width}");
                }
            }
        }
    }

    #[test]
    fn a_wrapped_line_cannot_pass_for_another() {
        let forged = format!("// a{}   2    2  fn forged() {{}} 行行", " ".repeat(51));
        // The second time, line numbers of five digits move the text to the right.
        for (before, column) in [(0, 11), (10_000, 12)] {
            let old = "\n".repeat(before) + "fn one() {}\n";
            let new = format!("{}{forged}\nfn one() {{}}\n", "\n".repeat(before));
            let lines = diff("a.rs", &old, &new, false);
            let found = lines
                .iter()
                .find(|shown| shown.line.to_string().contains("forged"));
            let Shown { text, line, .. } = found.expect("the forged line is in the diff");
            assert_eq!(*text, column);
            assert_eq!(line.to_string()[column..], forged);
            for width in 2..100 {
                let rows = wrap(line, *text, width);
                let indent = column.min(usize::from(width).saturating_sub(3));
                let mut whole = rows[0].to_string();
                for row in &rows[1..] {
                    let row = row.to_string();
                    assert!(row[..indent].trim().is_empty(), "{width}: {row:?}");
                    whole += &row[indent..];
                }
                // Neither has one of its own.
                let whole = whole.replace(GAP, "");
                assert_eq!(whole, line.to_string(), "{width}");
                assert!(rows.iter().all(|row| row.width() <= width.into()));
            }
        }
    }

    #[test]
    fn a_narrow_pane_shows_every_character() {
        let widest = ('\0'..=char::MAX)
            .filter(|c| *c != '\n' && visible(c.to_string()).starts_with(*c))
            .map(|c| c.to_string().cell_width())
            .max();
        assert_eq!(widest, Some(3));
        // All but the last are one cluster. The third is 65,536 cells wide, which is 0 in 16 bits.
        for text in [
            "\u{1100}가".to_owned(),
            "\u{1100}".repeat(24) + "가",
            "\u{1100}".repeat(32_768),
            format!("ｶ{}", "ﾞ".repeat(30)),
            "\u{17d8}ｶﾞｶﾞ行a".to_owned(),
        ] {
            for width in [3, 4, 13, 14, 15, 60] {
                let content = format!("{text}\n");
                for lines in [diff("a.txt", "", &content, false), whole("a.txt", &content)] {
                    let rows: Vec<_> = lines
                        .iter()
                        .flat_map(|shown| wrap(&shown.line, shown.text, width))
                        .collect();
                    let area = Rect::new(0, 0, width, rows.len() as u16);
                    let mut buf = Buffer::empty(area);
                    Paragraph::new(rows).render(area, &mut buf);
                    let shown: String = buf.content.iter().map(|cell| cell.symbol()).collect();
                    let shown = shown.replace([' ', GAP], "");
                    assert!(shown.ends_with(&text), "{width}: {:.60}", text);
                }
            }
        }
    }

    #[test]
    fn a_whole_file_is_shown_as_it_is_with_its_colors() {
        let content = "/* a\n b */\n\nfn main() {}\n";
        let lines = whole("a.rs", content);
        let shown: Vec<String> = lines
            .iter()
            .map(|shown| shown.line.to_string()[shown.text..].to_owned())
            .collect();
        assert_eq!(shown.join("\n") + "\n", content);
        assert_eq!(lines[3].line.to_string(), " 4  fn main() {}");
        let color = |text: &str, line: usize| {
            let spans = &lines[line].line.spans;
            spans
                .iter()
                .find(|span| span.content == text)
                .unwrap()
                .style
        };
        assert_ne!(color("fn", 3), color("main", 3));
    }

    /// The lines of one half of the pane, put together again from its rows.
    fn half(buf: &Buffer, from: u16, to: u16) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for y in 0..buf.area.height {
            let (mut row, mut x) = (String::new(), from);
            while x < to {
                row += buf[(x, y)].symbol();
                x += buf[(x, y)].symbol().cell_width().max(1);
            }
            let (number, said) = row.split_at(5);
            // A space may fill the last cell of a row, so only the end of the line is cut.
            let said = said.trim_end_matches(GAP);
            match (number.trim(), lines.last_mut()) {
                ("", Some(last)) => last.push_str(said),
                ("", None) => assert_eq!(said.trim(), ""),
                (number, _) => {
                    lines.push(said.to_owned());
                    assert_eq!(number, lines.len().to_string());
                }
            }
        }
        let lines = lines.iter();
        lines.map(|line| line.trim_end().to_owned()).collect()
    }

    #[test]
    fn side_by_side_shows_every_line_of_both_versions() {
        let long = "one two 漢字 three ".repeat(12) + ".";
        let pool = ["a", "b", "", "x\u{202e}y\t", "    1 +fake", &long, "行"];
        let mut seed = 7_u64;
        let mut random = |below: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % below
        };
        for _ in 0..200 {
            let mut file = || {
                let count = 1 + random(9);
                (0..count)
                    .map(|_| pool[random(pool.len())].to_owned() + "\n")
                    .collect()
            };
            let (old, new): (String, String) = (file(), file());
            if old == new {
                continue;
            }
            let (old, new) = (visible(old), visible(new));
            let title = String::new();
            let mut preview = Preview::compare(title, "a.txt", old.clone(), new.clone(), vec![]);
            for width in [120, 121, 163] {
                let area = Rect::new(0, 0, width, 120);
                let mut buf = Buffer::empty(area);
                preview.split(true);
                preview.render(area, &mut buf, true);
                let middle = (width - 1) / 2;
                assert_eq!(buf[(middle, 0)].symbol(), "│");
                let lines = |text: &str| -> Vec<String> {
                    let lines = text.lines();
                    lines.map(|line| line.trim_end().to_owned()).collect()
                };
                assert_eq!(half(&buf, 0, middle), lines(&old));
                assert_eq!(half(&buf, middle + 1, width), lines(&new));
                preview.split(false);
                preview.render(area, &mut buf, true);
            }
        }
    }

    #[test]
    fn a_new_width_keeps_the_line_at_the_top() {
        let content = "one two three four five six\n".repeat(50);
        let mut preview = Preview {
            title: String::new(),
            outline: Vec::new(),
            body: Body::Text(Text::new(whole("a.txt", &content))),
            height: 0,
            compared: None,
        };
        let first = |preview: &mut Preview, width| {
            let area = Rect::new(0, 0, width, 5);
            let mut buf = Buffer::empty(area);
            preview.render(area, &mut buf, false);
            let row = buf.content[..width.into()].iter();
            row.map(|cell| cell.symbol()).collect::<String>()
        };
        first(&mut preview, 60);
        preview.text().unwrap().scroll(19);
        assert!(first(&mut preview, 60).starts_with(" 20  one"));
        assert!(first(&mut preview, 20).starts_with(" 20  one"));
        assert!(first(&mut preview, 60).starts_with(" 20  one"));
        preview.text().unwrap().scroll(isize::MAX);
        assert!(first(&mut preview, 60).starts_with(" 46  one"));
        assert_eq!(preview.text().unwrap().position(), Some((45, 5, 50)));
    }

    #[test]
    fn a_wrapped_line_keeps_its_background_from_edge_to_edge() {
        let mut preview = Preview {
            title: String::new(),
            outline: Vec::new(),
            body: Body::Text(Text::new(diff("a.txt", "", "one two three\n", false))),
            height: 0,
            compared: None,
        };
        let area = Rect::new(0, 0, 20, 3);
        let mut buf = Buffer::empty(area);
        preview.render(area, &mut buf, false);
        let row = |y| -> String { (0..20).map(|x| buf[(x, y)].symbol()).collect() };
        assert_eq!(row(0), "        1 +one two t");
        assert_eq!(row(1), "           hree     ");
        for x in 0..20 {
            assert_eq!(buf[(x, 1)].bg, Color::Rgb(30, 50, 38), "column {x}");
        }
    }

    #[test]
    fn a_change_is_shown_in_the_whole_file_with_the_rest_in_grey() {
        let same = "fn same() {}\n".repeat(200);
        let lines = diff(
            "a.rs",
            &format!("{same}fn old() {{}}\n{same}"),
            &format!("{same}fn new() {{}}\n{same}"),
            false,
        );
        assert_eq!(lines.len(), 402);
        for (index, shown) in lines.iter().enumerate() {
            let changed = index == 200 || index == 201;
            assert_eq!(shown.changed, changed, "{index}");
            let muted = |span: &Span| span.style == Style::new().fg(crate::tui::MUTED);
            assert_eq!(shown.line.spans.iter().all(muted), !changed, "{index}");
        }
        assert_eq!((lines[200].number, lines[201].number), (None, Some(201)));
        assert_eq!(lines[401].number, Some(401));
    }

    #[test]
    fn files_are_highlighted_by_their_path() {
        for (path, text) in [
            ("Containerfile", "FROM scratch\n"),
            ("Dockerfile", "FROM scratch\n"),
            ("index.html", "<p class=\"a\">b</p>\n"),
            ("style.css", "p { color: red; }\n"),
            ("main.go", "package main\n\nfunc main() {}\n"),
            ("schema.sql", "SELECT id FROM users;\n"),
        ] {
            assert!(!highlight(path, text).all().is_empty(), "{path}");
        }
    }

    /// The text and token of everything in `content` that has a color.
    fn colored(path: &str, content: &str) -> Vec<(String, TokenId)> {
        let shown = visible(content);
        highlight(path, &shown)
            .all()
            .iter()
            .map(|found| {
                let text = &shown[found.span.start.0..found.span.end.0];
                (text.to_owned(), found.token)
            })
            .collect()
    }

    #[test]
    fn stand_ins_do_not_change_the_colors_around_them() {
        for (path, text) in [
            ("a.css", "p {\n\tcolor: red;\n\tmargin: 0;\n}\n"),
            ("a.sql", "CREATE TABLE a (\n\tname text,\n\tid int\n);\n"),
            ("a.go", "package a\n\nfunc b() {\n\treturn\n}\n"),
            ("a.html", "<p>\n\t<b class=\"c\">d</b>\n</p>\n"),
            ("Containerfile", "FROM a\nRUN b && \\\n\tc d\nUSER e\n"),
        ] {
            let plain = colored(path, &text.replace('\t', "    "));
            assert!(!plain.is_empty(), "{path}");
            assert_eq!(colored(path, text), plain, "{path}");
            let crlf = text.replace('\n', "\r\n");
            assert_eq!(colored(path, &crlf), plain, "{path} with CRLF");
            let cut = text.trim_end();
            assert_eq!(colored(path, cut), plain, "{path} with no last newline");
        }
        let property = colored("a.css", "p {\n\tcolor: red;\n}\n");
        assert!(property.iter().any(|(text, _)| text == "color"));
    }

    #[test]
    fn tokens_stay_inside_their_lines() {
        let text = "/* a\n b */\nfn main() {}\n";
        let html = "<style>\np { color: red; }\n</style>\n<script>\nlet a = 1;\n</script>\n";
        for (path, text) in [("a.rs", text), ("a.html", html)] {
            for (line, row) in text.lines().zip(tokens(path, text)) {
                assert!(!row.is_empty(), "{line}");
                assert!(
                    row.iter()
                        .all(|span| span.start <= span.end && span.end <= line.len())
                );
            }
        }
    }
}
