//! Giving a file or folder another tier: choose one, look at the edit, write it.

use countersign_core::config::{Change, Paths, Row, plan};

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
    chosen: usize,
    /// Where the rows were drawn last.
    area: Rect,
}

impl Choice {
    /// The path, and the tier in the row at a place on the screen.
    pub(super) fn at(&self, at: Position) -> Option<(String, Tier)> {
        let row = self.area.rows().position(|row| row.contains(at))?;
        let (_, tier, _) = TIERS.get(row)?;
        Some((self.path.clone(), *tier))
    }
}

/// An edit to look at before it is written.
pub(super) struct Confirm {
    change: Change,
    top: usize,
    height: usize,
}

impl Confirm {
    pub(super) fn new(change: Change) -> Self {
        Self {
            change,
            top: 0,
            height: 1,
        }
    }

    pub(super) fn scroll(&mut self, by: isize) {
        self.top = self.top.saturating_add_signed(by);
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
        self.mode = Mode::Tier(Choice {
            path,
            now,
            chosen: chosen.unwrap_or(0),
            area: Rect::default(),
        });
    }

    /// What a key does while a tier is chosen.
    pub(super) fn tier_key(&mut self, mut choice: Choice, key: KeyCode) {
        match key {
            KeyCode::Esc | KeyCode::Char('q') => return,
            KeyCode::Enter => return self.confirm_tier(&choice.path, TIERS[choice.chosen].1),
            KeyCode::Down | KeyCode::Char('j') => {
                choice.chosen = (choice.chosen + 1).min(TIERS.len() - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => choice.chosen = choice.chosen.saturating_sub(1),
            KeyCode::Char(typed) => {
                if let Some((_, tier, _)) = TIERS.iter().find(|(key, ..)| *key == typed) {
                    return self.confirm_tier(&choice.path, *tier);
                }
            }
            _ => {}
        }
        self.mode = Mode::Tier(choice);
    }

    /// Show the edit that puts `path` in a tier, or say why there is none.
    pub(super) fn confirm_tier(&mut self, path: &str, to: Tier) {
        let change = Paths::new(&self.repo, self.report.paths())
            .and_then(|paths| plan(&audit::read(&self.repo, CONFIG)?, &paths, path, to));
        match change {
            Ok(change) => {
                self.mode = Mode::Confirm(Confirm::new(change));
            }
            Err(err) => self.message = Some((RED, format!("{err:#}"))),
        }
    }

    /// What a key does while an edit is shown. Only `y` writes it.
    pub(super) fn confirm_key(&mut self, mut confirm: Confirm, key: KeyCode) -> Flow {
        let page = confirm.height as isize;
        match key {
            KeyCode::Char('y') if !confirm.change.is_empty() => {
                return match confirm.change.write(&self.repo) {
                    Ok(()) => Flow::Configured(confirm.change.file()),
                    Err(err) => {
                        self.message = Some((RED, format!("{err:#}")));
                        Flow::Stay
                    }
                };
            }
            KeyCode::Down | KeyCode::Char('j') => confirm.scroll(1),
            KeyCode::Up | KeyCode::Char('k') => confirm.scroll(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => confirm.scroll(page),
            KeyCode::PageUp => confirm.scroll(-page),
            KeyCode::Esc | KeyCode::Char('q' | 'n') => return Flow::Stay,
            _ if confirm.change.is_empty() => return Flow::Stay,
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
