//! The lines of a file or a diff in rows that fit the pane, and where the reader is in them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use countersign_core::notes::Note;
use countersign_core::visible::{GAP, in_word, original, visible_line};
use karet_diff::view::pad_diff_lines;
use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Widget};

use crate::code::words;
use crate::preview::{shown_at, wrap};
use crate::tui::{ACCENT, AMBER, PEACH, SELECTED};

/// One line of a file or a diff, as the screen has it.
pub struct Shown {
    pub line: Line<'static>,
    /// The column its text starts in, after the line numbers and the marker.
    pub text: usize,
    /// Its number in the file, from 1. A line that was taken out has none.
    pub number: Option<usize>,
    /// Its number in the version this is compared with, if it has one there.
    pub old: Option<usize>,
    /// What happened to it since the last audit, if anything did.
    pub change: Option<Change>,
    /// Side by side, the old line and the column its text starts in.
    pub beside: Option<(Line<'static>, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    /// An old line has a new one in its place.
    Both,
}

/// Which lines of a file were on the screen, whichever way it was shown.
#[derive(Default)]
pub struct Seen {
    new: BTreeSet<usize>,
    /// Those of the versions it was compared with, by the title of each comparison.
    old: BTreeMap<String, BTreeSet<usize>>,
}

/// Where the changes are, from the reader and from what is on the screen.
#[derive(Debug, PartialEq, Eq)]
pub struct Around {
    pub all: usize,
    /// How many start at the reader or above, and whether the reader is in the last one of them.
    pub at: usize,
    pub inside: bool,
    /// How many are all above the screen, and the line to go to for the nearest.
    pub above: Option<(usize, usize)>,
    pub below: Option<(usize, usize)>,
}

/// The least width to show two versions side by side in.
pub const ROOM: u16 = 120;

/// Where each `query` in `said` is. Capital letters only matter when the query has one.
pub fn matches(said: &str, query: &str) -> Vec<Range<usize>> {
    let exact = query.contains(char::is_uppercase);
    let same = |a: char, b: char| a == b || !exact && a.to_lowercase().eq(b.to_lowercase());
    let mut found = Vec::new();
    if query.is_empty() {
        return found;
    }
    for (start, _) in said.char_indices() {
        let mut there = said[start..].char_indices();
        let fits = query
            .chars()
            .all(|c| there.next().is_some_and(|(_, is)| same(is, c)));
        if fits {
            let end = there.next().map_or(said.len(), |(at, _)| start + at);
            found.push(start..end);
        }
    }
    found
}

impl Shown {
    /// What it says in the file, and where that is on the screen, as `original` has it.
    fn said(&self) -> (String, Vec<(usize, usize)>) {
        original(&self.line.to_string()[self.text..])
    }

    /// The line as rows of the pane, with the text at `chosen` marked.
    fn rows(&self, width: u16, chosen: Option<Range<usize>>) -> Vec<Line<'static>> {
        let mut rows = match chosen {
            Some(chosen) => wrap(&marked(&self.line, chosen), self.text, width),
            None => wrap(&self.line, self.text, width),
        };
        pad_diff_lines(&mut rows, width);
        rows
    }
}

/// `line` with the text at `chosen` in the colors of a choice.
fn marked(line: &Line<'static>, chosen: Range<usize>) -> Line<'static> {
    let mut at = 0;
    let mut spans = Vec::new();
    for span in &line.spans {
        let from = chosen.start.clamp(at, at + span.content.len()) - at;
        let to = chosen.end.clamp(at, at + span.content.len()) - at;
        at += span.content.len();
        for (part, inside) in [
            (0..from, false),
            (from..to, true),
            (to..span.content.len(), false),
        ] {
            let mut span = Span::styled(span.content[part].to_owned(), span.style);
            if inside {
                span.style = span.style.fg(SELECTED).bg(ACCENT);
            }
            spans.push(span);
        }
    }
    Line::from(spans).style(line.style)
}

/// The name the reader chose, and the line it is on.
pub struct Picked {
    line: String,
    at: Range<usize>,
}

impl Picked {
    pub fn name(&self) -> &str {
        &self.line[self.at.clone()]
    }

    /// What the code says the name belongs to: `A` in `A::name`, `self` in `self.name`.
    pub fn owner(&self) -> Option<&str> {
        let before = &self.line[..self.at.start];
        let field = before.strip_suffix('.');
        let before = before.strip_suffix("::").or(field)?;
        let owner = &before[before.trim_end_matches(in_word).len()..];
        // What a variable is cannot be told from its name.
        (!owner.is_empty() && (field.is_none() || owner == "self")).then_some(owner)
    }

    /// The number after a path, as in `src/a.rs:12`.
    pub fn line_after(&self) -> Option<usize> {
        let after = self.line[self.at.end..].strip_prefix(':')?;
        let digits = after.find(|c: char| !c.is_ascii_digit());
        after[..digits.unwrap_or(after.len())].parse().ok()
    }
}

struct Row {
    shown: Line<'static>,
    /// Its part of the old line, when that is shown beside it.
    beside: Option<Line<'static>>,
    /// The line it is from, or the first one it stands for.
    from: usize,
    kind: RowKind,
    /// Whether it was on the screen since the lines were broken into rows.
    seen: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowKind {
    /// Part of the line itself.
    Line,
    /// Stands for lines that are folded away.
    Fold,
    /// A note on the line.
    Note,
}

/// Lines that can be hidden together, by index.
struct Fold {
    first: usize,
    last: usize,
    closed: bool,
}

/// What the numbers of a file never have in them, so no line of one passes for a row of ours.
fn aside(mark: char, text: String, column: usize, color: Color) -> Line<'static> {
    let mark = format!("{mark:>width$} ", width = column.saturating_sub(1));
    Line::from(vec![mark.fg(color), text.fg(color)])
}

/// A file or a diff, broken into rows that fit the pane, so nothing sits past its edge.
pub struct Text {
    lines: Vec<Shown>,
    /// The lines of each change. What did not change is between any two of them.
    changes: Vec<Range<usize>>,
    folds: Vec<Fold>,
    /// Each with its line, and whether that says what it did when the note was made.
    notes: Vec<(usize, bool, Note)>,
    rows: Vec<Row>,
    /// Whether the rows have to be made again although the width is the same.
    stale: bool,
    width: u16,
    height: usize,
    /// The first row on the screen.
    top: usize,
    /// The row the reader is at.
    cursor: usize,
    /// A line to go to once there are rows, and how many rows to leave above it.
    target: Option<(usize, Option<usize>)>,
    /// The name the reader chose: its line, and where it is in what that says.
    chosen: Option<(usize, Range<usize>)>,
}

impl Text {
    /// Starts at the first change, or at the top when there is none.
    pub fn new(lines: Vec<Shown>) -> Self {
        let mut changes: Vec<Range<usize>> = Vec::new();
        for (at, _) in lines.iter().enumerate().filter(|(_, l)| l.change.is_some()) {
            match changes.last_mut() {
                Some(last) if last.end == at => last.end += 1,
                _ => changes.push(at..at + 1),
            }
        }
        let first = changes.first().map(|change| change.start);
        Self {
            lines,
            changes,
            folds: Vec::new(),
            notes: Vec::new(),
            rows: Vec::new(),
            stale: false,
            width: 0,
            height: 0,
            top: 0,
            cursor: 0,
            target: first.map(|line| (line, None)),
            chosen: None,
        }
    }

    /// Put rows of ours above the file, and start there. They have a `>` where the numbers are, and are no
    /// change of the file.
    pub fn say_first(&mut self, rows: impl Iterator<Item = (String, Color)>) {
        let column = self.lines.first().map_or(4, |line| line.text).max(2);
        let shown = rows.map(|(said, color)| Shown {
            line: aside('>', said, column, color),
            text: column,
            number: None,
            old: None,
            change: None,
            beside: None,
        });
        let before = self.lines.len();
        self.lines.splice(0..0, shown);
        let added = self.lines.len() - before;
        for change in &mut self.changes {
            *change = change.start + added..change.end + added;
        }
        for fold in &mut self.folds {
            (fold.first, fold.last) = (fold.first + added, fold.last + added);
        }
        self.target = Some((0, None));
        self.stale = true;
    }

    /// Say which lines of the file can be folded, by number.
    ///
    /// Not where there is a change: folding must never hide one.
    pub fn foldable(mut self, ranges: Vec<(usize, usize)>) -> Self {
        let index = |number: usize| self.lines.iter().position(|l| l.number == Some(number));
        self.folds = ranges
            .into_iter()
            .filter_map(|(first, last)| {
                let (first, last) = (index(first)?, index(last)?);
                let mut inside = self.lines[first..=last].iter();
                let kept = inside.any(|line| line.change.is_some());
                (!kept).then_some(Fold {
                    first,
                    last,
                    closed: false,
                })
            })
            .collect();
        self
    }

    /// Whether it has two versions side by side.
    fn is_split(&self) -> bool {
        self.lines.iter().any(|line| line.beside.is_some())
    }

    /// How wide the old version is and how wide the new one, in a pane of this width.
    fn halves(&self, width: u16) -> (u16, u16) {
        if !self.is_split() {
            return (0, width);
        }
        let old = width.saturating_sub(1) / 2;
        (old, width.saturating_sub(old + 1))
    }

    /// Take over the notes, the folds and the place of `old`, which showed the same another way.
    pub fn follow(&mut self, old: &Self) {
        self.set_notes(old.notes.iter().map(|(.., note)| note.clone()).collect());
        if old.hidden() > 0 {
            self.fold(true);
        }
        let above = match old.target {
            Some((_, above)) => above,
            None if old.rows.is_empty() => return,
            None => Some(old.above()),
        };
        if let Some(number) = old.number() {
            self.go_to(number, above);
        }
    }

    /// Close or open every fold.
    pub fn fold(&mut self, closed: bool) {
        self.folds.iter_mut().for_each(|fold| fold.closed = closed);
        self.stale = true;
    }

    /// Open the fold the reader is at. Says whether there is one.
    pub fn unfold(&mut self) -> bool {
        let folded = self
            .rows
            .get(self.cursor)
            .is_some_and(|row| row.kind == RowKind::Fold);
        folded && self.open(self.at())
    }

    /// Open the fold that hides a line.
    fn open(&mut self, line: usize) -> bool {
        let hides = |fold: &&mut Fold| fold.closed && (fold.first..=fold.last).contains(&line);
        let fold = self.folds.iter_mut().find(hides);
        let found = fold.map(|fold| fold.closed = false).is_some();
        self.stale |= found;
        found
    }

    /// Show `notes`, all of this file, on their lines.
    pub fn set_notes(&mut self, notes: Vec<Note>) {
        self.stale |= !(notes.is_empty() && self.notes.is_empty());
        if notes.is_empty() || self.lines.is_empty() {
            self.notes.clear();
            return;
        }
        // Lines that were taken out have no number, so the others are in order.
        let there = self.lines.iter().enumerate();
        let there = there.filter(|(_, line)| line.number.is_some());
        let (at, said): (Vec<usize>, Vec<String>) =
            there.map(|(index, line)| (index, line.said().0)).unzip();
        let last = self.lines.len() - 1;
        let place = |note: Note| {
            let now = note.find(&said);
            let line = at.get(now.unwrap_or(note.line) - 1).copied();
            (line.unwrap_or(last), now.is_some(), note)
        };
        self.notes = notes.into_iter().map(place).collect();
        self.notes.sort_by_key(|(line, ..)| *line);
    }

    /// The first note on the line the reader is at.
    pub fn note_here(&self) -> Option<&Note> {
        let at = self.at();
        let mut notes = self.notes.iter();
        notes.find(|(line, ..)| *line == at).map(|(.., note)| note)
    }

    /// The number of the line the reader is at, and what it says, unless it is folded or taken out.
    pub fn here(&self) -> Option<(usize, String)> {
        let folded = self.rows.get(self.cursor)?.kind == RowKind::Fold;
        let line = self.lines.get(self.at()).filter(|_| !folded)?;
        Some((line.number?, line.said().0))
    }

    pub fn has_folds(&self) -> bool {
        !self.folds.is_empty()
    }

    /// How many lines are folded away.
    pub fn hidden(&self) -> usize {
        let closed = self.folds.iter().filter(|fold| fold.closed);
        closed.map(|fold| fold.last - fold.first + 1).sum()
    }

    /// Break the lines again when the width or the folds changed.
    ///
    /// Another width keeps the line at the top, and a fold keeps the reader's in its place.
    fn fit(&mut self, width: u16) {
        if self.width == width && !self.stale {
            return;
        }
        let above = (self.width == width).then(|| self.above());
        self.stale = false;
        let line = |row: usize| self.rows.get(row).map_or(0, |row| row.from);
        let (top, at) = (line(self.top), line(self.cursor));
        let into = self.cursor.saturating_sub(self.row(at));
        self.width = width;
        let (left, width) = self.halves(width);
        self.rows.clear();
        let mut from = 0;
        while let Some(line) = self.lines.get(from) {
            let mut closed = self.folds.iter().filter(|fold| fold.closed);
            let fold = closed.find(|fold| fold.first == from);
            let row = |kind| {
                move |shown| Row {
                    shown,
                    beside: None,
                    from,
                    kind,
                    seen: false,
                }
            };
            let Some(Fold { first, last, .. }) = fold else {
                let first = self.rows.len();
                let rows = line.rows(width, None).into_iter();
                self.rows.extend(rows.map(row(RowKind::Line)));
                if let Some((old, text)) = &line.beside {
                    let mut old = wrap(old, *text, left);
                    pad_diff_lines(&mut old, left);
                    // Both start on one row, and the shorter one waits for the other.
                    let indent = line.text.min(usize::from(width).saturating_sub(3));
                    while self.rows.len() < first + old.len() {
                        self.rows
                            .push(row(RowKind::Line)(" ".repeat(indent).into()));
                    }
                    for (row, old) in self.rows[first..].iter_mut().zip(old) {
                        row.beside = Some(old);
                    }
                }
                for (_, same, note) in self.notes.iter().filter(|(line, ..)| *line == from) {
                    let mut text = visible_line(&note.text);
                    if !same {
                        text = format!("(the line has changed since) {text}");
                    }
                    let note = aside('✎', text, line.text, PEACH);
                    let rows = wrap(&note, line.text, width).into_iter();
                    self.rows.extend(rows.map(row(RowKind::Note)));
                }
                from += 1;
                continue;
            };
            let mut text = format!("{} lines folded, enter opens them", last - first + 1);
            let notes = self.notes.iter();
            let notes = notes.filter(|(line, ..)| (*first..=*last).contains(line));
            match notes.count() {
                0 => {}
                1 => text += ", with 1 note",
                count => text += &format!(", with {count} notes"),
            }
            let line = aside('⋯', text, line.text, AMBER);
            let rows = wrap(&line, self.lines[from].text, width);
            self.rows.extend(rows.into_iter().map(row(RowKind::Fold)));
            from = last + 1;
        }
        self.top = self.row(top);
        let rows = self.rows.iter().filter(|row| row.from == at).count();
        self.cursor = self.row(at) + into.min(rows.saturating_sub(1));
        if let Some(above) = above {
            self.top = self.cursor.saturating_sub(above);
        }
    }

    /// The first row of a line, or of what stands for it.
    fn row(&self, line: usize) -> usize {
        let after = self.rows.partition_point(|row| row.from <= line);
        let from = self.rows[..after].last().map_or(0, |row| row.from);
        self.rows.partition_point(|row| row.from < from)
    }

    /// The line the reader is at.
    fn at(&self) -> usize {
        match (self.target, self.rows.get(self.cursor)) {
            (Some((line, _)), _) => line,
            (None, Some(row)) => row.from,
            (None, None) => 0,
        }
    }

    fn last_top(&self) -> usize {
        self.rows.len().saturating_sub(self.height)
    }

    /// Move what is shown by rows, and the reader with it. Past either end it stays there.
    pub fn scroll(&mut self, by: isize) {
        let from = self.top;
        self.top = from.saturating_add_signed(by).min(self.last_top());
        self.cursor = self.cursor + self.top - from;
    }

    /// Move the reader by rows. What is shown follows, with a third of the pane beyond the reader.
    pub fn step(&mut self, by: isize) {
        let last = self.rows.len().saturating_sub(1);
        self.cursor = self.cursor.saturating_add_signed(by).min(last);
        let beyond = self.height / 3;
        let low = (self.cursor + 1 + beyond).saturating_sub(self.height);
        let high = self.cursor.saturating_sub(beyond);
        self.top = self.top.max(low).min(high).min(self.last_top());
    }

    /// Go to a line of the file, with `above` rows over it, or a third of the pane.
    pub fn go_to(&mut self, number: usize, above: Option<usize>) {
        let after = |line: &Shown| line.number.is_some_and(|found| found >= number);
        let line = self.lines.iter().position(after);
        self.target = Some((line.unwrap_or(self.lines.len().saturating_sub(1)), above));
    }

    /// The name the reader chose, if it is on the line the reader is at.
    fn chosen(&self) -> Option<&Range<usize>> {
        let (line, at) = self.chosen.as_ref()?;
        (*line == self.at()).then_some(at)
    }

    pub fn picked(&self) -> Option<Picked> {
        let at = self.chosen()?.clone();
        let line = self.lines[self.at()].said().0;
        Some(Picked { line, at })
    }

    /// Choose `name` where the reader is, if the line has it.
    pub fn pick(&mut self, name: &str) {
        let line = self.at();
        let Some(shown) = self.lines.get(line).filter(|_| !name.is_empty()) else {
            return;
        };
        let said = shown.said().0;
        let mut found = words(&said, |_| false).into_iter();
        let found = found.find(|at| said[at.clone()] == *name);
        self.chosen = found.map(|at| (line, at));
    }

    /// Choose the next name that is `known`, or the one before, and go to its line.
    pub fn next_name(
        &mut self,
        forward: bool,
        is_path: impl Fn(&str) -> bool,
        known: impl Fn(&str) -> bool,
    ) {
        if self.rows.is_empty() {
            return;
        }
        let at = self.at();
        let chosen = self.chosen().map(|chosen| chosen.start);
        let names = |line: usize| {
            let said = self.lines[line].said().0;
            let mut names = words(&said, &is_path);
            names.retain(|at| known(&said[at.clone()]));
            names
        };
        let is_hidden = |line: usize| {
            let mut closed = self.folds.iter().filter(|fold| fold.closed);
            closed.any(|fold| (fold.first..=fold.last).contains(&line))
        };
        let found = if forward {
            (at..self.lines.len())
                .filter(|line| !is_hidden(*line))
                .find_map(|line| {
                    let after = |name: &Range<usize>| {
                        line > at || chosen.is_none_or(|chosen| name.start > chosen)
                    };
                    Some((line, names(line).into_iter().find(after)?))
                })
        } else {
            (0..=at)
                .rev()
                .filter(|line| !is_hidden(*line))
                .find_map(|line| {
                    let before = |name: &Range<usize>| {
                        line < at || chosen.is_some_and(|chosen| name.start < chosen)
                    };
                    Some((line, names(line).into_iter().rfind(before)?))
                })
        };
        if let Some((line, name)) = found {
            self.choose(line, name);
        }
    }

    /// Where a search starts: the line, and what is chosen in it.
    pub fn spot(&self) -> (usize, Option<usize>) {
        (self.at(), self.chosen().map(|chosen| chosen.start))
    }

    /// Choose the next `query` after `from`, or the one before, and go on at the other end. One at the
    /// start of `from` counts when nothing is chosen there. Says whether there is any.
    pub fn search(
        &mut self,
        query: &str,
        (from, chosen): (usize, Option<usize>),
        forward: bool,
    ) -> bool {
        let len = self.lines.len();
        // The line itself comes twice: what is beyond `from` first, and the rest of it last.
        let found = (0..=len).find_map(|by| {
            if len == 0 {
                return None;
            }
            let by_line = if forward { by } else { len - by };
            let line = (from + by_line) % len;
            let mut found = matches(&self.lines[line].said().0, query).into_iter();
            let is_beyond = |at: &Range<usize>| match (by, chosen) {
                (0, Some(chosen)) if forward => at.start > chosen,
                (0, Some(chosen)) => at.start < chosen,
                (0, None) => forward,
                _ => true,
            };
            let found = if forward {
                found.find(is_beyond)
            } else {
                found.rfind(is_beyond)
            };
            Some((line, found?))
        });
        let Some((line, at)) = found else {
            return false;
        };
        if self.open(line) || self.rows.is_empty() || self.stale {
            self.target = Some((line, None));
            self.chosen = Some((line, at));
        } else {
            self.target = None;
            self.choose(line, at);
        }
        true
    }

    /// Choose the text at `name` in a line, and go to the row it is on.
    fn choose(&mut self, line: usize, name: Range<usize>) {
        {
            let (_, moves) = self.lines[line].said();
            let to = self.lines[line].text + shown_at(&moves, name.start);
            self.cursor = self.row(line);
            let mut before = 0;
            while let Some(row) = self.rows.get(self.cursor) {
                before += self.said(row, self.cursor > self.row(line)).len();
                let more = self.rows.get(self.cursor + 1);
                if before > to
                    || more.is_none_or(|row| row.from != line || row.kind != RowKind::Line)
                {
                    break;
                }
                self.cursor += 1;
            }
            self.chosen = Some((line, name));
            self.step(0);
        }
    }

    /// The cells left empty before each row of a line but its first.
    fn indent(&self, line: usize) -> usize {
        let most = usize::from(self.halves(self.width).1).saturating_sub(3);
        self.lines[line].text.min(most)
    }

    /// What a row has of its line, without what stands in for the rest of the row.
    fn said(&self, row: &Row, later: bool) -> String {
        let from = if later { self.indent(row.from) } else { 0 };
        let shown = row.shown.to_string();
        shown[from..].trim_end_matches(GAP).to_owned()
    }

    /// Go to the next change, or the one before. Says whether there is one.
    pub fn change(&mut self, forward: bool) -> bool {
        let at = self.at();
        let mut starts = self.changes.iter().map(|change| change.start);
        let found = if forward {
            starts.find(|start| *start > at)
        } else {
            starts.rfind(|start| *start < at)
        };
        if let Some(line) = found {
            self.show(line);
        }
        found.is_some()
    }

    pub fn has_changes(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Go to a line by its index, as `bar` and `around` have it.
    pub fn show(&mut self, line: usize) {
        if let Some(last) = self.lines.len().checked_sub(1) {
            self.target = Some((line.min(last), None));
        }
    }

    /// The first row of a change, and the one after its last.
    fn rows_of(&self, change: &Range<usize>) -> (usize, usize) {
        let end = self.rows.partition_point(|row| row.from < change.end);
        (self.row(change.start), end)
    }

    /// Where the changes are, unless there are none or it was not drawn yet.
    pub fn around(&self) -> Option<Around> {
        if self.changes.is_empty() || self.rows.is_empty() {
            return None;
        }
        let here = self.at();
        let at = self.changes.partition_point(|change| change.start <= here);
        let inside = at
            .checked_sub(1)
            .is_some_and(|last| self.changes[last].contains(&here));
        let all = self.changes.len();
        let above = self
            .changes
            .partition_point(|change| self.rows_of(change).1 <= self.top);
        let bottom = self.top + self.height;
        let shown = self
            .changes
            .partition_point(|change| self.rows_of(change).0 < bottom);
        let start = |index: usize| self.changes[index].start;
        Some(Around {
            all,
            at,
            inside,
            above: above.checked_sub(1).map(|last| (above, start(last))),
            below: (shown < all).then(|| (all - shown, start(shown))),
        })
    }

    /// For each of `height` cells that stand for the whole file: the line to go to, and what changed there.
    pub fn bar(&self, height: u16) -> Vec<(usize, Option<Change>)> {
        let (height, all) = (usize::from(height), self.rows.len());
        if all == 0 {
            return Vec::new();
        }
        let cells = (0..height).map(|cell| (self.rows[cell * all / height].from, None));
        let mut cells: Vec<(usize, Option<Change>)> = cells.collect();
        for (at, row) in self.rows.iter().enumerate() {
            let change = self.lines[row.from].change;
            let (Some(change), Some(cell)) = (change, cells.get_mut(at * height / all)) else {
                continue;
            };
            match cell.1 {
                None => *cell = (row.from, Some(change)),
                Some(was) if was != change => cell.1 = Some(Change::Both),
                Some(_) => {}
            }
        }
        cells
    }

    /// Add the lines that are on the screen to `seen`, once all rows of them were. `title` says what this is
    /// compared with.
    pub fn see(&mut self, title: &str, seen: &mut Seen) {
        let end = self.rows.len().min(self.top + self.height);
        let Some(shown) = self.rows.get_mut(self.top..end) else {
            return;
        };
        shown.iter_mut().for_each(|row| row.seen = true);
        let mut from = self.top;
        while from < end {
            let line = self.rows[from].from;
            let (first, last) = self.rows_of(&(line..line + 1));
            from = last;
            let mut rows = self.rows[first..last].iter();
            let is_seen = |row: &Row| match row.kind {
                RowKind::Line => row.seen,
                RowKind::Fold => false,
                RowKind::Note => true,
            };
            if !rows.all(is_seen) {
                continue;
            }
            let Shown { number, old, .. } = &self.lines[line];
            seen.new.extend(number);
            if old.is_some() {
                let lines = seen.old.entry(title.to_owned()).or_default();
                lines.extend(old);
            }
        }
    }

    /// How many changes have a line that is not in `seen`, and how many there are.
    pub fn unseen(&self, title: &str, seen: &Seen) -> (usize, usize) {
        let old = seen.old.get(title);
        let is_seen = |line: &Shown| {
            line.number.is_none_or(|number| seen.new.contains(&number))
                && line
                    .old
                    .is_none_or(|number| old.is_some_and(|old| old.contains(&number)))
        };
        let changes = self.changes.iter();
        let unseen = changes.filter(|change| !self.lines[(*change).clone()].iter().all(is_seen));
        (unseen.count(), self.changes.len())
    }

    /// The number of the line the reader is at, or of the next one when that was taken out.
    pub fn number(&self) -> Option<usize> {
        let (before, after) = self.lines.split_at(self.at().min(self.lines.len()));
        let next = after.iter().find_map(|line| line.number);
        next.or_else(|| before.iter().rev().find_map(|line| line.number))
    }

    /// How many rows are above the reader.
    pub fn above(&self) -> usize {
        self.cursor.saturating_sub(self.top)
    }

    /// Put the reader at a row of the pane, and choose the name in that cell. Says whether that was
    /// chosen already.
    pub fn point(&mut self, row: usize, column: usize, is_path: impl Fn(&str) -> bool) -> bool {
        let old = self.picked().and(self.chosen.take());
        let column = match self.halves(self.width).0 {
            0 => Some(column),
            left => column.checked_sub(usize::from(left) + 1),
        };
        self.cursor = (self.top + row).min(self.rows.len().saturating_sub(1));
        let Some(row) = self
            .rows
            .get(self.cursor)
            .filter(|row| row.kind == RowKind::Line)
        else {
            return false;
        };
        // Names are only found in the new version.
        let Some(column) = column else {
            return false;
        };
        let line = row.from;
        let first = self.row(line);
        let before = (first..self.cursor)
            .map(|at| self.said(&self.rows[at], at > first).len())
            .sum::<usize>();
        let later = self.cursor > first;
        let mut cells = 0;
        let mut within = 0;
        for part in row.shown.styled_graphemes(Style::default()) {
            cells += usize::from(part.symbol.cell_width());
            if cells > column {
                break;
            }
            within += part.symbol.len();
        }
        let skipped = if later { self.indent(line) } else { 0 };
        let shown = &self.lines[line];
        let Some(at) = (before + within)
            .checked_sub(skipped)
            .and_then(|at| at.checked_sub(shown.text))
        else {
            return false;
        };
        let (said, moves) = shown.said();
        let found = words(&said, is_path)
            .into_iter()
            .find(|name| (shown_at(&moves, name.start)..shown_at(&moves, name.end)).contains(&at));
        self.chosen = found.map(|name| (line, name));
        self.chosen.is_some() && self.chosen == old
    }

    /// The number of the first line on the screen.
    pub fn first_number(&self) -> Option<usize> {
        let from = self.rows.get(self.top)?.from;
        self.lines[from..].iter().find_map(|line| line.number)
    }

    /// What the line with this number says on the screen.
    pub fn line(&self, number: usize) -> Option<String> {
        let line = self.lines.iter().find(|line| line.number == Some(number))?;
        Some(line.line.to_string()[line.text..].to_owned())
    }

    /// The first row shown, how many can be, and how many there are, unless all of them are shown.
    pub fn position(&self) -> Option<(usize, usize, usize)> {
        (self.rows.len() > self.height).then_some((self.top, self.height, self.rows.len()))
    }

    /// Draw the rows, and with `reading` where the reader is.
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, reading: bool) {
        self.height = area.height.into();
        if let Some((line, _)) = self.target {
            self.open(line);
        }
        self.fit(area.width);
        if let Some((line, above)) = self.target.take() {
            self.cursor = self.row(line);
            let above = above.unwrap_or(self.height / 3);
            self.top = self.cursor.saturating_sub(above);
        }
        self.top = self.top.min(self.last_top());
        let end = self.rows.len().min(self.top + self.height);
        self.cursor = self.cursor.clamp(self.top, end.max(self.top + 1) - 1);
        let rows = &self.rows[self.top..end];
        let (left, width) = self.halves(area.width);
        let area = Rect {
            x: area.right() - width,
            width,
            ..area
        };
        for (row, y) in rows.iter().zip(area.y..).filter(|_| left > 0) {
            if let Some(old) = &row.beside {
                buf.set_line(area.x - left - 1, y, old, left);
            }
            buf.set_line(area.x - 1, y, &"│".fg(ACCENT).into(), 1);
        }
        let mut shown: Vec<Line> = rows.iter().map(|row| row.shown.clone()).collect();
        if let Some(chosen) = self.chosen().filter(|_| reading) {
            let line = &self.lines[self.at()];
            let (_, moves) = line.said();
            let place = |at| line.text + shown_at(&moves, at);
            let chosen = place(chosen.start)..place(chosen.end);
            let first = self.row(self.at());
            for (at, row) in line.rows(area.width, Some(chosen)).into_iter().enumerate() {
                let on_screen = (first + at).checked_sub(self.top);
                if let Some(old) = on_screen.and_then(|at| shown.get_mut(at)) {
                    *old = row;
                }
            }
        }
        Paragraph::new(shown).render(area, buf);
        if !reading {
            return;
        }
        // Beside the text, whose colors say other things.
        let at = self.at();
        let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
        for (row, place) in rows.iter().zip(area.rows()) {
            if row.from == at {
                let width = self.lines[at].text as u16;
                buf.set_style(Rect { width, ..place }.intersection(area), style);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_found_whatever_its_case_unless_that_was_typed() {
        assert_eq!(matches("Ab aB ab", "ab"), [0..2, 3..5, 6..8]);
        assert_eq!(matches("Ab aB ab aB", "aB"), [3..5, 9..11]);
        assert_eq!(matches("aaa", "aa"), [0..2, 1..3]);
        assert_eq!(matches("İx ÄÖ äö", "äö"), [4..8, 9..13]);
        assert!(matches("a", "").is_empty() && matches("a", "ab").is_empty());
    }

    #[test]
    fn a_search_goes_round_both_ways() {
        let mut text = text(9, &[2, 5], &[]);
        draw(&mut text, 4);
        let mut found = Vec::new();
        for forward in [true, true, true, false, false, false] {
            let from = text.spot();
            assert!(!text.search("G", from, forward));
            assert!(text.search("bcdefg", from, forward));
            draw(&mut text, 4);
            found.push(text.spot());
        }
        let (two, five) = ((2, Some(1)), (5, Some(1)));
        assert_eq!(found, [two, five, two, five, two, five]);
    }

    /// Lines of three cells, `wide` of which take three rows.
    fn text(lines: usize, wide: &[usize], changed: &[usize]) -> Text {
        let line = |index: usize| Shown {
            line: Line::from(if wide.contains(&index) {
                "abcdefg"
            } else {
                "abc"
            }),
            text: 0,
            number: Some(index + 1),
            old: None,
            change: changed.contains(&index).then_some(Change::Added),
            beside: None,
        };
        Text::new((0..lines).map(line).collect())
    }

    fn draw(text: &mut Text, height: u16) -> (usize, usize) {
        draw_at(text, 3, height)
    }

    fn draw_at(text: &mut Text, width: u16, height: u16) -> (usize, usize) {
        let area = Rect::new(0, 0, width, height);
        text.render(area, &mut Buffer::empty(area), true);
        (text.top, text.cursor)
    }

    #[test]
    fn every_row_of_a_long_line_can_be_read() {
        let mut text = text(30, &[5], &[]);
        assert_eq!(draw(&mut text, 2), (0, 0));
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..32 {
            seen.insert(text.cursor);
            assert!((text.top..text.top + 2).contains(&text.cursor));
            text.step(1);
            draw(&mut text, 2);
        }
        assert_eq!(seen.len(), 32);
        assert_eq!(text.number(), Some(30));
    }

    #[test]
    fn the_reader_stays_away_from_the_edge_until_the_file_ends() {
        let mut text = text(100, &[], &[]);
        draw(&mut text, 9);
        text.step(5);
        assert_eq!(draw(&mut text, 9), (0, 5));
        text.step(1);
        assert_eq!(draw(&mut text, 9), (1, 6));
        text.step(isize::MAX);
        assert_eq!(draw(&mut text, 9), (91, 99));
        text.step(-6);
        assert_eq!(draw(&mut text, 9), (90, 93));
        // Scrolling takes the reader along.
        text.scroll(-10);
        assert_eq!(draw(&mut text, 9), (80, 83));
    }

    #[test]
    fn changes_are_visited_one_run_at_a_time() {
        let mut text = text(100, &[], &[10, 11, 50, 99]);
        draw(&mut text, 9);
        assert_eq!(text.number(), Some(11));
        assert!(text.change(true));
        assert_eq!(draw(&mut text, 9), (47, 50));
        assert!(text.change(true) && !text.change(true));
        draw(&mut text, 9);
        assert!(text.change(false) && text.change(false) && !text.change(false));
        assert_eq!(draw(&mut text, 9), (7, 10));
    }

    #[test]
    fn the_bar_has_every_change_where_it_is_in_the_file() {
        let mut text = text(100, &[], &[10, 11, 50, 99]);
        draw(&mut text, 10);
        let bar = text.bar(10);
        let marked: Vec<usize> = (0..10).filter(|cell| bar[*cell].1.is_some()).collect();
        assert_eq!(marked, [1, 5, 9]);
        // A cell goes to its first change, or to the first line that it stands for.
        let lines: Vec<usize> = bar.iter().map(|(line, _)| *line).collect();
        assert_eq!(lines, [0, 10, 20, 30, 40, 50, 60, 70, 80, 99]);
        // Two kinds of change in one cell.
        text.lines[12].change = Some(Change::Removed);
        assert_eq!(text.bar(10)[1].1, Some(Change::Both));
        assert_eq!(text.bar(0), []);
    }

    #[test]
    fn changes_are_counted_from_the_reader_and_from_the_screen() {
        let mut text = text(100, &[], &[10, 11, 50, 99]);
        assert_eq!(text.around(), None);
        draw(&mut text, 9);
        let mut at = |line| {
            text.show(line);
            draw(&mut text, 9);
            let around = text.around().unwrap();
            let Around { at, inside, .. } = around;
            (at, inside, around.above, around.below)
        };
        assert_eq!(at(0), (0, false, None, Some((3, 10))));
        assert_eq!(at(11), (1, true, None, Some((2, 50))));
        assert_eq!(at(30), (1, false, Some((1, 10)), Some((2, 50))));
        assert_eq!(at(99), (3, true, Some((2, 50)), None));
    }

    #[test]
    fn a_line_was_seen_once_all_its_rows_were() {
        let mut text = text(9, &[2], &[2]);
        let mut seen = Seen::default();
        // The line has three rows, and two of them fit.
        text.show(0);
        draw(&mut text, 2);
        for unseen in [1, 1, 1, 0] {
            text.see("", &mut seen);
            assert_eq!(text.unseen("", &seen), (unseen, 1));
            text.scroll(1);
            draw(&mut text, 2);
        }
    }

    #[test]
    fn rows_of_ours_are_no_change_of_the_file() {
        let mut text = text(30, &[], &[0, 20]);
        text.say_first([("about".to_owned(), ACCENT)].into_iter());
        assert_eq!(draw(&mut text, 9), (0, 0));
        let around = text.around().unwrap();
        assert_eq!((around.all, around.at), (2, 0));
        assert!(text.change(true));
        assert_eq!(text.number(), Some(1));
        assert!(text.change(true) && !text.change(true));
        assert_eq!(text.number(), Some(21));
    }

    #[test]
    fn folding_says_what_it_hides_and_keeps_the_reader_in_place() {
        let mut text = text(60, &[], &[45]).foldable(vec![(3, 12), (20, 29), (41, 50)]);
        text.go_to(20, Some(4));
        assert_eq!(draw_at(&mut text, 60, 9), (15, 19));
        text.fold(true);
        // The change keeps the last one open.
        assert_eq!(text.hidden(), 20);
        // Ten lines above it became one row.
        assert_eq!(draw_at(&mut text, 60, 9), (6, 10));
        let said: Vec<String> = text.rows.iter().map(|row| row.shown.to_string()).collect();
        assert!(said.iter().any(|row| row.contains('⋯')), "{said:?}");
        assert_eq!(text.number(), Some(20));
        assert!(text.unfold() && !text.unfold());
        assert_eq!(draw_at(&mut text, 60, 9), (6, 10));
        assert_eq!(text.hidden(), 10);
        // Going to a hidden line opens what hides it.
        text.go_to(5, None);
        draw_at(&mut text, 60, 9);
        assert_eq!((text.number(), text.hidden()), (Some(5), 0));
    }

    #[test]
    fn a_name_is_the_one_under_the_mouse_on_any_row_of_its_line() {
        let shown = countersign_core::visible::visible("\tone(\u{200b}two_three, 行four, five)\n");
        let shown = shown.trim_end_matches('\n').to_owned();
        for width in 7..60 {
            let mut text = Text::new(vec![Shown {
                line: Line::from(format!(" 1  {shown}")),
                text: 4,
                number: Some(1),
                old: None,
                change: None,
                beside: None,
            }]);
            let area = Rect::new(0, 0, width, 40);
            let mut buf = Buffer::empty(area);
            text.render(area, &mut buf, true);
            // Every cell that has a letter of a name gives that name.
            let mut found = Vec::new();
            for (row, column) in (0..40).flat_map(|y| (0..width).map(move |x| (y, x))) {
                let symbol = buf[(column, row)].symbol().to_owned();
                if column < 4 || !["o", "w", "行", "u", "i"].contains(&&*symbol) {
                    continue;
                }
                assert!(!text.point(row.into(), column.into(), |_| false));
                let picked = text.picked().map(|picked| picked.name().to_owned());
                found.push((symbol, picked.unwrap_or_default()));
                assert!(text.point(row.into(), column.into(), |_| false));
                text.chosen = None;
            }
            let found: Vec<(&str, &str)> = found.iter().map(|(a, b)| (&a[..], &b[..])).collect();
            let all = [
                ("o", "one"),
                ("w", "two_three"),
                ("o", "two_three"),
                ("行", "行four"),
                ("o", "行four"),
                ("u", "行four"),
                ("i", "five"),
            ];
            assert_eq!(found, all, "{width}");
        }
    }

    #[test]
    fn names_are_chosen_one_after_another() {
        let said = ["a b", "", "c", "d a"];
        let lines = said.iter().enumerate().map(|(index, said)| Shown {
            line: Line::from(*said),
            text: 0,
            number: Some(index + 1),
            old: None,
            change: None,
            beside: None,
        });
        let mut text = Text::new(lines.collect());
        draw_at(&mut text, 20, 9);
        let mut step = |forward| {
            text.next_name(forward, |_| false, |name| name != "c");
            let picked = text.picked().unwrap();
            format!("{}{}", picked.name(), text.number().unwrap())
        };
        assert_eq!([true; 5].map(&mut step), ["a1", "b1", "d4", "a4", "a4"]);
        assert_eq!([false; 4].map(&mut step), ["d4", "b1", "a1", "a1"]);
    }

    #[test]
    fn a_name_knows_what_it_belongs_to() {
        let owner = |line: &str, name: &str| {
            let at = line.rfind(name).unwrap();
            let at = at..at + name.len();
            let line = line.to_owned();
            Picked { line, at }.owner().map(str::to_owned)
        };
        assert_eq!(owner("a(Kind::new())", "new").as_deref(), Some("Kind"));
        assert_eq!(owner("self.new()", "new").as_deref(), Some("self"));
        assert_eq!(owner("kind.new()", "new"), None);
        assert_eq!(owner("new()", "new"), None);
        let line = "see a.rs:12.".to_owned();
        assert_eq!(Picked { line, at: 4..8 }.line_after(), Some(12));
    }

    #[test]
    fn nothing_is_too_small_to_draw() {
        for height in 0..4 {
            for lines in 0..4 {
                let mut text = text(lines, &[0], &[]);
                draw(&mut text, height);
                text.step(1);
                text.scroll(1);
                text.go_to(9, None);
                text.change(true);
                draw(&mut text, height);
            }
        }
    }
}
