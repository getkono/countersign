//! The history of a file, a folder or everything, and what changed between two versions in it.

use super::*;
use crate::history::{History, Row, Tone};
use crate::preview::Side;

/// What is open of the history.
pub(super) struct View {
    /// The file or folder that was selected.
    path: String,
    /// Whether to show the history of everything instead.
    all: bool,
    rows: Vec<Row>,
    chosen: usize,
    /// The version to compare the next one with, instead of what is there now.
    from: Option<Version>,
    /// What changed between two versions, while that is open.
    difference: Option<Preview>,
    /// The first line on the screen.
    top: usize,
    height: usize,
    /// Where the lines were drawn last, and the row that each of them is from.
    area: Rect,
    drawn: Vec<usize>,
}

type Version = (String, String, Option<Pin>);

impl View {
    fn step(&mut self, by: isize) {
        let last = self.rows.len().saturating_sub(1);
        self.chosen = self.chosen.saturating_add_signed(by).min(last);
    }

    fn version(&self) -> Option<&Version> {
        self.rows.get(self.chosen)?.version.as_ref()
    }

    /// Go to the next or previous thing that nobody has put right.
    fn seek(&mut self, forward: bool) -> bool {
        // The row after it says that it is not repaired.
        let wrong = |at: &usize| {
            let row = &self.rows[*at];
            row.tone == Tone::Wrong && row.text.starts_with('!')
        };
        let found = if forward {
            (self.chosen + 1..self.rows.len()).find(wrong)
        } else {
            (0..self.chosen).rev().find(wrong)
        };
        self.chosen = found.unwrap_or(self.chosen);
        found.is_some()
    }

    pub(super) fn is_difference(&self) -> bool {
        self.difference.is_some()
    }
}

impl App {
    /// Show the history of the selected file or folder.
    pub(super) fn open_history(&mut self) {
        if self.history.is_none() {
            match History::load(&self.repo) {
                Ok(history) => {
                    self.again = history.to_audit_again();
                    self.history = Some(history);
                }
                Err(err) => {
                    self.message = Some((RED, format!("{err:#}")));
                    return;
                }
            }
        }
        let path = self.nodes[self.selected].path.trim_end_matches('/');
        let mut view = View {
            path: path.to_owned(),
            all: false,
            rows: Vec::new(),
            chosen: 0,
            from: None,
            difference: None,
            top: 0,
            height: 1,
            area: Rect::default(),
            drawn: Vec::new(),
        };
        self.read_history(&mut view);
        self.mode = Mode::History(Box::new(view));
    }

    fn read_history(&self, view: &mut View) {
        let path = if view.all { "" } else { &view.path };
        let history = self.history.as_ref();
        view.rows = history.map_or_else(Vec::new, |history| history.rows(path));
        let first = view.rows.iter().position(|row| row.version.is_some());
        (view.chosen, view.top) = (first.unwrap_or(0), 0);
    }

    pub(super) fn history_key(&mut self, mut view: Box<View>, key: KeyCode) {
        if let Some(open) = &mut view.difference {
            let page = open.page();
            let text = open.text();
            match key {
                KeyCode::Esc | KeyCode::Char('h' | 'q') | KeyCode::Left => view.difference = None,
                _ => {
                    if let Some(text) = text {
                        self.message = difference_key(text, key, page);
                    }
                }
            }
            self.mode = Mode::History(view);
            return;
        }
        let page = view.height as isize;
        match key {
            KeyCode::Esc if view.from.is_some() => view.from = None,
            KeyCode::Esc | KeyCode::Char('h' | 'q' | 'H') | KeyCode::Left => return,
            KeyCode::Down | KeyCode::Char('j') => view.step(1),
            KeyCode::Up | KeyCode::Char('k') => view.step(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => view.step(page),
            KeyCode::PageUp => view.step(-page),
            KeyCode::Home | KeyCode::Char('g') => view.step(isize::MIN),
            KeyCode::End | KeyCode::Char('G') => view.step(isize::MAX),
            KeyCode::Char('n' | 'N') => {
                let forward = key == KeyCode::Char('n');
                if !view.seek(forward) {
                    let which = if forward { "after" } else { "before" };
                    let text = format!("Nothing {which} this is left to repair.");
                    self.message = Some((AMBER, text));
                }
            }
            KeyCode::Tab => {
                view.all = !view.all;
                self.read_history(&mut view);
            }
            KeyCode::Char('v') => match view.version().cloned() {
                Some(version) => {
                    view.from = Some(version);
                    let text =
                        "Choose another version of this file to compare it with, then enter.";
                    self.message = Some((MUTED, text.to_owned()));
                }
                None => self.message = Some(no_version()),
            },
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => {
                match self.compare_versions(&view) {
                    Ok(preview) => view.difference = Some(preview),
                    Err(message) => self.message = Some(message),
                }
            }
            _ => {}
        }
        self.mode = Mode::History(view);
    }

    /// What changed from the chosen version to now or, when one was chosen before, from that to this.
    fn compare_versions(&self, view: &View) -> std::result::Result<Preview, (Color, String)> {
        let chosen = view.version().ok_or_else(no_version)?;
        let (path, label, pin) = chosen;
        let signed = |label: &String, pin: &Option<Pin>| {
            Side::signed(&self.repo, label.clone(), pin.as_ref())
        };
        let sides = match &view.from {
            Some((other, ..)) if other != path => {
                let text = format!("Choose a version of {}, or press esc.", visible_path(other));
                return Err((AMBER, text));
            }
            Some((_, old, was)) => signed(old, was).and_then(|old| Ok((old, signed(label, pin)?))),
            None => signed(label, pin)
                .and_then(|old| Ok((old, Side::now(&self.repo, &self.report.commit, path)?))),
        };
        let (old, new) = sides.map_err(|err| (RED, format!("{err:#}")))?;
        Ok(Preview::between(path, &old, &new))
    }

    /// What a turn of the wheel or, with 0, a click at `at` does.
    pub(super) fn history_mouse(&mut self, mut view: Box<View>, at: Position, by: isize) {
        if let Some(open) = &mut view.difference {
            if let Some(text) = open.text() {
                text.scroll(by);
            }
        } else if by != 0 {
            view.step(by);
        } else if view.area.contains(at) {
            let line = view.top + usize::from(at.y - view.area.y);
            if let Some(row) = view.drawn.get(line).copied() {
                let again = row == view.chosen;
                view.chosen = row;
                if again {
                    return self.history_key(view, KeyCode::Enter);
                }
            }
        }
        self.mode = Mode::History(view);
    }

    /// Whether the history can be believed, for the status line.
    pub(super) fn history_status(&self) -> Line<'static> {
        let Some(history) = &self.history else {
            return Line::default();
        };
        let color = match (&history.unclear, history.open()) {
            (None, 0) => MUTED,
            _ => RED,
        };
        format!(" {}", history.verdict()).fg(color).into()
    }

    pub(super) fn draw_history(&mut self, frame: &mut Frame, area: Rect) {
        let Mode::History(view) = &mut self.mode else {
            return;
        };
        if let Some(open) = &mut view.difference {
            draw_open(frame, area, open, true);
            return;
        }
        let title = if view.all || view.path.is_empty() {
            " history of everything ".to_owned()
        } else {
            format!(" history of {} ", visible_path(&view.path))
        };
        let title = cut_to(title.into(), area.width.saturating_sub(2));
        let block = pane(String::new(), ACCENT).title(title);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if view.rows.is_empty() {
            let text = " No record is about this. tab shows the history of everything.";
            frame.render_widget(cut_to(text.fg(MUTED).into(), inner.width), inner);
        }
        let mut lines = Vec::new();
        view.drawn.clear();
        for (index, row) in view.rows.iter().enumerate() {
            let is_from = row.version.is_some() && row.version == view.from;
            let style = match row.tone {
                Tone::Commit => Style::new().fg(ACCENT).bold(),
                Tone::Plain => Style::new(),
                Tone::Muted => Style::new().fg(MUTED),
                Tone::Repaired => Style::new().fg(AMBER),
                Tone::Wrong => Style::new().fg(RED),
            };
            let mut text = Line::from(Span::styled(row.text.clone(), style));
            if is_from {
                text.push_span("  compare from here".fg(ACCENT));
            }
            let room = inner
                .width
                .saturating_sub(row.lanes.chars().count() as u16 + 2);
            for (part, text) in wrap(&text, 4, room.max(8)).into_iter().enumerate() {
                let lanes = if part == 0 { &row.lanes } else { &row.below };
                let mut line = Line::from(format!(" {lanes} ").fg(MUTED));
                line.extend(text.spans);
                lines.push(line);
                view.drawn.push(index);
            }
        }
        view.area = inner;
        view.height = usize::from(inner.height).max(1);
        // All lines of the chosen row are in view, or the first ones when there are too many.
        let first = view.drawn.partition_point(|row| *row < view.chosen);
        let end = view.drawn.partition_point(|row| *row <= view.chosen);
        view.top = view.top.max(end.saturating_sub(view.height)).min(first);
        view.top = view.top.min(lines.len().saturating_sub(view.height));
        let shown = lines.into_iter().zip(&view.drawn).skip(view.top);
        for (place, (line, row)) in inner.rows().zip(shown) {
            frame.render_widget(line, place);
            if *row == view.chosen {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
    }
}

/// The keys while a comparison is open, and what to say about one.
fn difference_key(text: &mut Text, key: KeyCode, page: isize) -> Option<(Color, String)> {
    match key {
        KeyCode::Down | KeyCode::Char('j') => text.step(1),
        KeyCode::Up | KeyCode::Char('k') => text.step(-1),
        KeyCode::Char('J') => text.scroll(1),
        KeyCode::Char('K') => text.scroll(-1),
        KeyCode::PageDown | KeyCode::Char(' ') => text.scroll(page),
        KeyCode::PageUp => text.scroll(-page),
        KeyCode::Home | KeyCode::Char('g') => text.step(isize::MIN),
        KeyCode::End | KeyCode::Char('G') => text.step(isize::MAX),
        KeyCode::Char('c' | 'C') => {
            let forward = key == KeyCode::Char('c');
            if !text.change(forward) {
                let which = if forward { "after" } else { "before" };
                return Some((AMBER, format!("No change {which} this line.")));
            }
        }
        _ => {}
    }
    None
}

fn no_version() -> (Color, String) {
    let text = "Choose a file below a record. That is a version to compare.";
    (AMBER, text.to_owned())
}
