//! The history of a file, a folder or everything, and what changed between two versions in it.

use countersign_core::history::{History, Row, Tone};

use super::*;
use crate::preview::Side;

/// What is open of the history.
pub(super) struct View {
    /// The file or folder that was selected, and the version of it when it is a file.
    path: String,
    about: Option<About>,
    /// Whether to show the history of everything instead.
    all: bool,
    rows: Vec<Row>,
    chosen: usize,
    /// The version to compare the next one with, instead of what is there now.
    from: Option<Version>,
    /// What changed between two versions, while that is open.
    difference: Option<Difference>,
    /// The first line on the screen.
    top: usize,
    height: usize,
    /// Where the lines were drawn last, and the row that each of them is from.
    area: Rect,
    drawn: Vec<usize>,
}

struct Difference {
    preview: Preview,
    /// The file as it is now, when that is one of the two.
    about: Option<About>,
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

    /// The row drawn at a place on the screen.
    pub(super) fn row_at(&self, at: Position) -> Option<usize> {
        if !self.area.contains(at) {
            return None;
        }
        let line = self.top + usize::from(at.y - self.area.y);
        self.drawn.get(line).copied()
    }

    /// What a key means while the history or a comparison in it is open.
    pub(super) fn on_key(&self, key: KeyCode) -> Option<Action> {
        let page = match &self.difference {
            Some(open) => open.preview.page(),
            None => self.height as isize,
        };
        let action = match key {
            KeyCode::Down | KeyCode::Char('j') => Action::Move(1),
            KeyCode::Up | KeyCode::Char('k') => Action::Move(-1),
            KeyCode::Home | KeyCode::Char('g') => Action::Move(isize::MIN),
            KeyCode::End | KeyCode::Char('G') => Action::Move(isize::MAX),
            KeyCode::Esc | KeyCode::Char('h' | 'q') | KeyCode::Left => Action::Close,
            _ if self.is_difference() => match key {
                KeyCode::Char('d') => Action::Split,
                KeyCode::Char('J') => Action::Scroll(1),
                KeyCode::Char('K') => Action::Scroll(-1),
                KeyCode::PageDown | KeyCode::Char(' ') => Action::Scroll(page),
                KeyCode::PageUp => Action::Scroll(-page),
                KeyCode::Char('c') => Action::Change { forward: true },
                KeyCode::Char('C') => Action::Change { forward: false },
                _ => return None,
            },
            KeyCode::Char('H') => Action::History,
            KeyCode::PageDown | KeyCode::Char(' ') => Action::Move(page),
            KeyCode::PageUp => Action::Move(-page),
            KeyCode::Char('n') => Action::Seek { forward: true },
            KeyCode::Char('N') => Action::Seek { forward: false },
            KeyCode::Tab => Action::All,
            KeyCode::Char('v') => Action::From,
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => Action::Accept,
            _ => return None,
        };
        Some(action)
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
                Ok(history) => self.history = Some(history),
                Err(err) => {
                    self.message = Some((RED, format!("{err:#}")));
                    return;
                }
            }
        }
        let path = self.nodes[self.selected].path.trim_end_matches('/');
        let mut view = View {
            path: path.to_owned(),
            about: self.about(path),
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

    /// Show the history as it is now in `view`, which was open before. Or else say why it has to close.
    pub(super) fn outdated_history(&mut self, view: &mut View) -> Option<String> {
        let about = view.about.as_ref().filter(|_| !view.all);
        let difference = view.difference.as_ref();
        let about = about
            .into_iter()
            .chain(difference.and_then(|open| open.about.as_ref()));
        if let Some(why) = self.changed(about) {
            return Some(why);
        }
        // The path is not on the screen, so going back to it starts from the version that is there now.
        if view.all {
            view.about = self.about(&view.path);
        }
        if self.history.is_none() {
            match History::load(&self.repo) {
                Ok(history) => self.history = Some(history),
                Err(err) => return Some(format!("{err:#}")),
            }
        }
        // What is new comes first, so the same row is as far from the end as before.
        let (chosen, top) = (view.chosen, view.top);
        let old = std::mem::take(&mut view.rows);
        self.read_history(view);
        if let Some(was) = old.get(chosen) {
            let is = |row: &Row| row.text == was.text && row.version == was.version;
            let after = old[chosen..].iter().filter(|row| is(row)).count();
            let rows = view.rows.iter().enumerate().rev();
            let mut same = rows.filter(|(_, row)| is(row)).map(|(at, _)| at);
            if let Some(at) = same.nth(after - 1) {
                (view.chosen, view.top) = (at, (top + at).saturating_sub(chosen));
            }
        }
        None
    }

    /// What `action` does while the history is open.
    pub(super) fn in_history(&mut self, mut view: Box<View>, action: Action) -> Flow {
        if let Some(open) = &mut view.difference {
            match action {
                Action::Close => view.difference = None,
                Action::Split => self.split = !self.split,
                _ => {
                    if let Some(text) = open.preview.text() {
                        self.message = in_difference(text, action);
                    }
                }
            }
            self.mode = Mode::History(view);
            return Flow::Stay;
        }
        match action {
            Action::Close if view.from.is_some() => view.from = None,
            Action::Close | Action::History => return Flow::Stay,
            Action::Move(by) => view.step(by),
            Action::Seek { forward } => {
                if !view.seek(forward) {
                    let which = if forward { "after" } else { "before" };
                    let text = format!("Nothing {which} this is left to repair.");
                    self.message = Some((AMBER, text));
                }
            }
            Action::All => {
                view.all = !view.all;
                self.read_history(&mut view);
            }
            Action::From => match view.version().cloned() {
                Some(version) => {
                    view.from = Some(version);
                    let text =
                        "Choose another version of this file to compare it with, then enter.";
                    self.message = Some((MUTED, text.to_owned()));
                }
                None => self.message = Some(no_version()),
            },
            Action::Accept => self.open_difference(&mut view),
            Action::Choose(row) if row == view.chosen => self.open_difference(&mut view),
            Action::Choose(row) if row < view.rows.len() => view.chosen = row,
            _ => {}
        }
        self.mode = Mode::History(view);
        Flow::Stay
    }

    fn open_difference(&mut self, view: &mut View) {
        match self.compare_versions(view) {
            Ok(preview) => {
                // Two versions that were signed never change.
                let now = view.version().filter(|_| view.from.is_none());
                let about = now.and_then(|(path, ..)| self.about(path));
                view.difference = Some(Difference { preview, about });
            }
            Err(message) => self.message = Some(message),
        }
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
            draw_open(frame, area, &mut open.preview, true, self.split);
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

/// What `action` does while a comparison is open, and what to say about it.
fn in_difference(text: &mut Text, action: Action) -> Option<(Color, String)> {
    match action {
        Action::Move(by) => text.step(by),
        Action::Scroll(by) => text.scroll(by),
        Action::Change { forward } if !text.change(forward) => {
            let which = if forward { "after" } else { "before" };
            return Some((AMBER, format!("No change {which} this line.")));
        }
        _ => {}
    }
    None
}

fn no_version() -> (Color, String) {
    let text = "Choose a file below a record. That is a version to compare.";
    (AMBER, text.to_owned())
}
