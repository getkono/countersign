//! The lines of a file or a diff in rows that fit the pane, and where the reader is in them.

use karet_diff::view::pad_diff_lines;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Widget};

use crate::preview::wrap;
use crate::tui::{AMBER, SELECTED};

/// One line of a file or a diff, as the screen has it.
pub struct Shown {
    pub line: Line<'static>,
    /// The column its text starts in, after the line numbers and the marker.
    pub text: usize,
    /// Its number in the file, from 1. A line that was taken out has none.
    pub number: Option<usize>,
    /// Whether it was added or taken out since the last audit.
    pub changed: bool,
}

struct Row {
    shown: Line<'static>,
    /// The line it is from, or the first one it stands for.
    from: usize,
    /// Whether it stands for lines that are folded away.
    fold: bool,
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
    folds: Vec<Fold>,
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
}

impl Text {
    /// Starts at the first change, or at the top when there is none.
    pub fn new(lines: Vec<Shown>) -> Self {
        let first = lines.iter().position(|line| line.changed);
        Self {
            lines,
            folds: Vec::new(),
            rows: Vec::new(),
            stale: false,
            width: 0,
            height: 0,
            top: 0,
            cursor: 0,
            target: first.map(|line| (line, None)),
        }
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
                let kept = self.lines[first..=last].iter().any(|line| line.changed);
                (!kept).then_some(Fold {
                    first,
                    last,
                    closed: false,
                })
            })
            .collect();
        self
    }

    /// Close or open every fold.
    pub fn fold(&mut self, closed: bool) {
        self.folds.iter_mut().for_each(|fold| fold.closed = closed);
        self.stale = true;
    }

    /// Open the fold the reader is at. Says whether there is one.
    pub fn unfold(&mut self) -> bool {
        let folded = self.rows.get(self.cursor).is_some_and(|row| row.fold);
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
        self.rows.clear();
        let mut from = 0;
        while let Some(line) = self.lines.get(from) {
            let mut closed = self.folds.iter().filter(|fold| fold.closed);
            let fold = closed.find(|fold| fold.first == from);
            let row = |shown| Row {
                shown,
                from,
                fold: fold.is_some(),
            };
            let Some(Fold { first, last, .. }) = fold else {
                for mut shown in wrap(&line.line, line.text, width) {
                    pad_diff_lines(std::slice::from_mut(&mut shown), width);
                    self.rows.push(row(shown));
                }
                from += 1;
                continue;
            };
            let text = format!("{} lines folded, enter opens them", last - first + 1);
            let line = aside('⋯', text, line.text, AMBER);
            let rows = wrap(&line, self.lines[from].text, width);
            self.rows.extend(rows.into_iter().map(row));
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

    /// Go to the next change, or the one before. Says whether there is one.
    pub fn change(&mut self, forward: bool) -> bool {
        let at = self.at();
        let starts = |line: &usize| {
            self.lines[*line].changed && !line.checked_sub(1).is_some_and(|b| self.lines[b].changed)
        };
        let found = if forward {
            (at + 1..self.lines.len()).find(starts)
        } else {
            (0..at).rev().find(starts)
        };
        if let Some(line) = found {
            self.target = Some((line, None));
        }
        found.is_some()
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

    /// Put the reader at a row of the pane.
    pub fn point(&mut self, row: usize) {
        self.cursor = (self.top + row).min(self.rows.len().saturating_sub(1));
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
        let shown: Vec<Line> = rows.iter().map(|row| row.shown.clone()).collect();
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
            changed: changed.contains(&index),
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
