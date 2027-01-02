//! Choosing which records of a retired key still count, before the list that retires it is signed.

use countersign_core::kept::{self, Retiring};

use super::action::on_typing;
use super::*;

const IN_COMMIT: &str = "\
A commit, by its ID, a tag or a branch, like one from before the key
was stolen. The records that it has still count, and no others.";

/// The records while they are chosen.
pub(super) struct Keep {
    /// As they were, to see whether they still are.
    was: Retiring,
    now: Retiring,
    list: List,
    /// The commit that is typed.
    commit: Option<String>,
    about: Option<About>,
    /// Where the rows were drawn last.
    area: Rect,
}

impl Keep {
    /// Whether it waits for something to be typed.
    pub(super) fn asks(&self) -> bool {
        self.commit.is_some()
    }

    pub(super) fn on_key(&self, key: KeyCode, ctrl: bool) -> Option<Action> {
        if self.asks() {
            return on_typing(key, ctrl);
        }
        match key {
            KeyCode::Esc | KeyCode::Char('q' | 'h') | KeyCode::Left => Some(Action::Close),
            KeyCode::Enter => Some(Action::Accept),
            KeyCode::Char(' ') => Some(Action::Toggle),
            KeyCode::Char('a') => Some(Action::All),
            KeyCode::Char('c') => Some(Action::InCommit),
            key => self.list.by(key).map(Action::Move),
        }
    }

    /// The row drawn at a place on the screen.
    pub(super) fn row_at(&self, at: Position) -> Option<usize> {
        let row = self.area.contains(at).then(|| at.y - self.area.y)?;
        let row = self.list.top + usize::from(row);
        (row < self.now.records.len()).then_some(row)
    }

    fn toggle(&mut self, row: usize) {
        if let Some(record) = self.now.records.get_mut(row) {
            self.list.at = row;
            record.counts = !record.counts;
        }
    }
}

impl App {
    /// List the records of the key that `who` stands for, or say why there is nothing to choose.
    pub(super) fn open_keep(&mut self, who: &str) -> bool {
        let found = self.report.one_retiring(who).cloned();
        let found = found.and_then(|found| {
            if found.records.is_empty() {
                bail!("{} signed nothing that counts", found.key);
            }
            Ok(found)
        });
        match found {
            Ok(found) => {
                self.mode = Mode::Keep(Box::new(Keep {
                    now: found.clone(),
                    was: found,
                    list: List::default(),
                    commit: None,
                    about: self.about(SIGNERS),
                    area: Rect::default(),
                }));
                true
            }
            Err(err) => {
                self.message = Some((AMBER, format!("{err:#}")));
                false
            }
        }
    }

    /// Why this has to close, if it does.
    pub(super) fn outdated_keep(&self, open: &Keep) -> Option<String> {
        let now = self
            .report
            .retiring
            .iter()
            .find(|one| one.key == open.was.key);
        let differs = || {
            let name = visible_line(&open.was.name);
            (now != Some(&open.was)).then(|| format!("What a key of {name} signed changed"))
        };
        self.changed(&open.about).or_else(differs)
    }

    /// What `action` does while records are chosen.
    pub(super) fn in_keep(&mut self, mut open: Box<Keep>, action: Action) -> Flow {
        if let Some(mut typed) = open.commit.take() {
            match action {
                Action::Close => {
                    self.mode = Mode::Keep(open);
                    return Flow::Stay;
                }
                Action::Accept => match kept::records_in(&self.repo, typed.trim()) {
                    Ok(there) => {
                        open.now.keep(&there);
                        let (count, all) = (open.now.chosen().len(), open.now.records.len());
                        let commit = visible_line(typed.trim());
                        let text = format!("{count} of these {all} records are in {commit}.");
                        self.message = Some((GREEN, text));
                        self.mode = Mode::Keep(open);
                        return Flow::Stay;
                    }
                    Err(err) => self.message = Some((RED, format!("{err:#}"))),
                },
                Action::Erase => {
                    typed.pop();
                }
                Action::Type(c) => typed.push(c),
                _ => {}
            }
            open.commit = Some(typed);
            self.mode = Mode::Keep(open);
            return Flow::Stay;
        }
        match action {
            Action::Close => {
                self.open_signers();
                return Flow::Stay;
            }
            Action::Accept => match self.choose_records(&open) {
                Ok(()) => return Flow::Undone,
                Err(err) => self.message = Some((RED, format!("{err:#}"))),
            },
            Action::Toggle => open.toggle(open.list.at),
            Action::Choose(row) => open.toggle(row),
            Action::All => {
                let all = open.now.records.iter().all(|record| record.counts);
                for record in &mut open.now.records {
                    record.counts = !all;
                }
            }
            Action::InCommit => open.commit = Some(String::new()),
            Action::Move(by) => open.list.step(by, open.now.records.len()),
            _ => {}
        }
        self.mode = Mode::Keep(open);
        Flow::Stay
    }

    /// Keep the choice in this checkout.
    fn choose_records(&mut self, open: &Keep) -> Result<()> {
        let (key, after) = (&open.now.key, open.now.chosen());
        let before = kept::chosen(&self.repo, key)?;
        kept::choose(&self.repo, key, Some(&after))?;
        let (count, all) = (after.len(), open.now.records.len());
        let name = visible_line(&open.now.name);
        self.chose(key, &open.now.name, before, after);
        let text = format!(
            "{count} of {all} records of {name} still count once {SIGNERS} is signed in this checkout."
        );
        self.message = Some((GREEN, text));
        Ok(())
    }

    pub(super) fn draw_keep(&mut self, frame: &mut Frame) {
        let Mode::Keep(open) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let len = open.now.records.len();
        let height = (len + 2).min(usize::from(screen.height.saturating_sub(2))) as u16;
        let width = screen.width.saturating_sub(4).min(110);
        let area = screen.centered(Constraint::Length(width), Constraint::Length(height));
        frame.render_widget(Clear, area);
        let title = format!(
            " {} of {len} records of {} still count ",
            open.now.chosen().len(),
            visible_line(&open.now.name)
        );
        let block = pane(String::new(), ACCENT).title(cut_to(title.into(), width - width.min(2)));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        open.area = inner;
        open.list.fit(inner.height, len);
        let rows = open.now.records.iter().enumerate().skip(open.list.top);
        for (place, (index, record)) in inner.rows().zip(rows) {
            let line = if record.counts {
                Line::from(format!(" [x] {}", record.label()))
            } else {
                format!(" [ ] {}", record.label()).fg(MUTED).into()
            };
            frame.render_widget(cut_to(line, place.width), place);
            if index == open.list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
        if let Some(typed) = &open.commit {
            let title = " Keep what was in a commit ".to_owned();
            draw_question(frame, title, ACCENT, IN_COMMIT, "Commit? ", typed);
        }
    }
}
