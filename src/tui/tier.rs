//! Giving a file or folder another tier: choose one, look at the edit, write it.

use countersign_core::config::{Change, Paths, Row, plan};
use countersign_core::signers::{self, Step};

use super::*;

/// The tiers with their keys, and what each means.
const TIERS: [(char, Tier, &str); 4] = [
    ('l', Tier::Locked, "a person must audit it before a release"),
    ('w', Tier::Warn, "reported when it changes, never blocks"),
    ('g', Tier::Generated, "written by a tool, never signed here"),
    ('o', Tier::Open, "nobody has to read it"),
];

/// The tiers to choose from.
pub(super) struct Choice {
    /// What gets one: a file, a folder, or `/` for the whole repository.
    path: String,
    /// The tier it has now, when that is one for a file.
    now: Option<Tier>,
    /// That file, and the config.
    about: Vec<About>,
    chosen: usize,
    /// Where the rows were drawn last.
    area: Rect,
}

impl Choice {
    /// The tier in the row at a place on the screen.
    pub(super) fn at(&self, at: Position) -> Option<Tier> {
        let row = self.area.rows().position(|row| row.contains(at))?;
        TIERS.get(row).map(|(_, tier, _)| *tier)
    }
}

/// What a key means while a tier is chosen.
pub(super) fn on_tier_key(key: KeyCode) -> Option<Action> {
    match key {
        KeyCode::Esc | KeyCode::Char('q') => Some(Action::Close),
        KeyCode::Enter => Some(Action::Accept),
        KeyCode::Down | KeyCode::Char('j') => Some(Action::Move(1)),
        KeyCode::Up | KeyCode::Char('k') => Some(Action::Move(-1)),
        KeyCode::Char(typed) => {
            let tier = TIERS.iter().find(|(key, ..)| *key == typed);
            tier.map(|(_, tier, _)| Action::Set(*tier))
        }
        _ => None,
    }
}

/// What an edit is for, to see whether it is still the same one.
pub(super) enum Wish {
    Tier(String, Tier),
    Signers(Step),
}

/// An edit to look at before it is written.
pub(super) struct Confirm {
    change: Change,
    wish: Wish,
    /// The files it was asked about.
    about: Vec<About>,
    top: usize,
    height: usize,
}

impl Confirm {
    pub(super) fn new(change: Change, wish: Wish, about: Vec<About>) -> Self {
        Self {
            change,
            wish,
            about,
            top: 0,
            height: 1,
        }
    }

    pub(super) fn scroll(&mut self, by: isize) {
        self.top = self.top.saturating_add_signed(by);
    }

    /// What a key means while the edit is shown. Only `y` writes it.
    pub(super) fn on_key(&self, key: KeyCode) -> Option<Action> {
        let page = self.height as isize;
        match key {
            KeyCode::Char('y') if !self.change.is_empty() => Some(Action::Yes),
            KeyCode::Down | KeyCode::Char('j') => Some(Action::Scroll(1)),
            KeyCode::Up | KeyCode::Char('k') => Some(Action::Scroll(-1)),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(Action::Scroll(page)),
            KeyCode::PageUp => Some(Action::Scroll(-page)),
            KeyCode::Esc | KeyCode::Char('q' | 'n') => Some(Action::Close),
            _ => self.change.is_empty().then_some(Action::Close),
        }
    }
}

impl App {
    /// Ask which tier the selected file or folder gets, or the whole repository.
    pub(super) fn choose_tier(&mut self, all: bool) {
        let now = self.current_tier().filter(|_| !all);
        let path = if all {
            "/".to_owned()
        } else {
            self.nodes[self.selected].path.clone()
        };
        let chosen = TIERS.iter().position(|(_, tier, _)| Some(*tier) == now);
        let about = [&path[..], CONFIG].map(|path| self.about(path));
        self.mode = Mode::Tier(Choice {
            about: about.into_iter().flatten().collect(),
            path,
            now,
            chosen: chosen.unwrap_or(0),
            area: Rect::default(),
        });
    }

    /// What `action` does while a tier is chosen.
    pub(super) fn in_tier(&mut self, mut choice: Choice, action: Action) -> Flow {
        let to = match action {
            Action::Close => return Flow::Stay,
            Action::Accept => TIERS[choice.chosen].1,
            Action::Set(tier) => tier,
            _ => {
                if let Action::Move(by) = action {
                    let to = choice.chosen.saturating_add_signed(by);
                    choice.chosen = to.min(TIERS.len() - 1);
                }
                self.mode = Mode::Tier(choice);
                return Flow::Stay;
            }
        };
        let wish = Wish::Tier(choice.path, to);
        match self.plan(&wish) {
            Ok(change) => self.mode = Mode::Confirm(Confirm::new(change, wish, choice.about)),
            Err(err) => self.message = Some((RED, format!("{err:#}"))),
        }
        Flow::Stay
    }

    /// The edit for what somebody wants, or why there is none.
    fn plan(&self, wish: &Wish) -> Result<Change> {
        match wish {
            Wish::Tier(path, to) => {
                let paths = Paths::new(&self.repo, self.report.paths())?;
                plan(&audit::read(&self.repo, CONFIG)?, &paths, path, *to)
            }
            Wish::Signers(step) => signers::plan(&self.repo, step),
        }
    }

    /// Why a choice that was open has to close, if it does.
    pub(super) fn outdated_choice(&self, choice: &Choice) -> Option<String> {
        let path = &choice.path;
        let is_there = path == "/" || self.nodes.iter().any(|node| node.path == *path);
        let gone = || (!is_there).then(|| format!("{} is gone", visible_path(path)));
        self.changed(&choice.about).or_else(gone)
    }

    /// Why an edit that was shown has to close, if it does: it would be another one now.
    pub(super) fn outdated_edit(&self, confirm: &Confirm) -> Option<String> {
        if let Some(why) = self.changed(&confirm.about) {
            return Some(why);
        }
        let was = &confirm.change;
        let now = match self.plan(&confirm.wish) {
            Ok(now) => now,
            Err(err) => return Some(format!("{err:#}")),
        };
        if (now.old(), now.new_text()) != (was.old(), was.new_text()) {
            return Some(format!("{} changed", was.file()));
        }
        // Not the kinds of the rows, which follow from the text.
        let after = |change: &Change| -> Vec<String> {
            change
                .after()
                .iter()
                .map(|(_, text)| text.clone())
                .collect()
        };
        let is_same = now.about() == was.about() && after(&now) == after(was);
        (!is_same).then(|| format!("What this edit of {} does changed", was.file()))
    }

    /// What `action` does while an edit is shown.
    pub(super) fn in_confirm(&mut self, mut confirm: Confirm, action: Action) -> Flow {
        match action {
            Action::Close => return Flow::Stay,
            Action::Yes if !confirm.change.is_empty() => {
                let change = &confirm.change;
                let written = match &confirm.wish {
                    Wish::Tier(..) => change.write(&self.repo),
                    Wish::Signers(step) => signers::write(&self.repo, step, change),
                };
                return match written {
                    Ok(()) => {
                        let file = confirm.change.file();
                        self.edited(confirm.change);
                        Flow::Configured(file)
                    }
                    Err(err) => {
                        self.message = Some((RED, format!("{err:#}")));
                        Flow::Stay
                    }
                };
            }
            Action::Scroll(by) => confirm.scroll(by),
            _ => {}
        }
        self.mode = Mode::Confirm(confirm);
        Flow::Stay
    }

    pub(super) fn draw_tiers(&mut self, frame: &mut Frame) {
        let Mode::Tier(choice) = &mut self.mode else {
            return;
        };
        let now = choice.now;
        let path = match choice.path.as_str() {
            "/" => "The whole repository, but for what a nearer entry covers".to_owned(),
            path => visible_path(path),
        };
        let width = frame.area().width.min(74);
        let mut about = wrap(&Line::from(path), 0, width.saturating_sub(4));
        // The tiers stay in view under a long path.
        cut(&mut about, frame.area().height.saturating_sub(7));
        let height = about.len() + TIERS.len() + 3;
        let area = frame
            .area()
            .centered(Constraint::Length(width), Constraint::Length(height as u16));
        frame.render_widget(Clear, area);
        let block = pane(" Change the tier ".to_owned(), ACCENT).padding(Padding::horizontal(1));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let [head, _, rows] = Layout::vertical([
            Constraint::Length(about.len() as u16),
            Constraint::Length(1),
            Constraint::Length(TIERS.len() as u16),
        ])
        .areas(inner);
        frame.render_widget(Paragraph::new(about), head);
        choice.area = rows;
        for (index, (row, (key, tier, means))) in rows.rows().zip(TIERS).enumerate() {
            let is = if Some(tier) == now { ", as now" } else { "" };
            let line = Line::from(vec![
                format!("{key}  ").fg(ACCENT),
                format!("{:<11}", tier.to_string()).into(),
                format!("{means}{is}").fg(MUTED),
            ]);
            frame.render_widget(cut_to(line, row.width), row);
            if index == choice.chosen {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(row, style);
            }
        }
    }

    pub(super) fn draw_confirm(&mut self, frame: &mut Frame) {
        let Mode::Confirm(confirm) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let width = screen.width.saturating_sub(4).min(110);
        let mut lines: Vec<Line> = Vec::new();
        for (row, text) in change_rows(&confirm.change) {
            lines.push(match row {
                Row::Text => text.into(),
                Row::Heading => text.bold().fg(ACCENT).into(),
                Row::Added => text.fg(GREEN).into(),
                Row::Removed => text.fg(RED).into(),
            });
        }
        if !confirm.change.is_empty() {
            let text = format!(
                "This signs nothing. Review and sign {} before a release.",
                confirm.change.file()
            );
            lines.extend([Line::default(), text.fg(AMBER).into()]);
        }
        let lines = lines.iter();
        let lines: Vec<Line> = lines
            .flat_map(|line| wrap(line, 4, width.saturating_sub(4)))
            .collect();
        let height = lines
            .len()
            .min(usize::from(screen.height.saturating_sub(4)));
        let area = screen.centered(
            Constraint::Length(width),
            Constraint::Length(height as u16 + 2),
        );
        confirm.height = usize::from(area.height.saturating_sub(2)).max(1);
        let last = lines.len().saturating_sub(confirm.height);
        confirm.top = confirm.top.min(last);
        let title = match (confirm.change.is_empty(), last) {
            (true, _) => " Nothing to change ",
            (false, 0) => " Write this? ",
            (false, _) => " Write this? ↑ ↓ for more ",
        };
        let block = pane(title.to_owned(), AMBER).padding(Padding::horizontal(1));
        frame.render_widget(Clear, area);
        // Not `scroll`, which counts rows in 16 bits.
        let shown = lines.into_iter().skip(confirm.top).take(confirm.height);
        let shown: Vec<Line> = shown.collect();
        frame.render_widget(Paragraph::new(shown).block(block), area);
    }
}
