//! Whether the signers here are those this computer knows: said before anything else, and settled on the spot.

use countersign_core::config::Row;
use countersign_core::trust::{Memory, Standing, Trust};

use super::*;

/// What the review knows about the signers besides what the repository says.
pub(super) struct Known {
    memory: Memory,
    pub(super) trust: Trust,
}

/// The box about it while it is open.
#[derive(Default)]
pub(super) struct Shown {
    typed: String,
    top: usize,
    height: usize,
}

impl Shown {
    pub(super) fn scroll(&mut self, by: isize) {
        self.top = self.top.saturating_add_signed(by);
    }
}

impl App {
    /// Compare the signers with what `memory` has, and say so first when there is something to say.
    pub fn remembering(mut self, memory: Memory) -> Result<Self> {
        let trust = memory.look(&self.repo, &self.report)?;
        if let Err(err) = memory.keep_up(&self.repo, &self.report, &trust) {
            self.message = Some((RED, format!("{err:#}")));
        }
        let is_news = !matches!(trust.standing, Standing::Unsigned | Standing::Trusted(0));
        if is_news {
            self.mode = Mode::Trust(Shown::default());
        }
        self.known = Some(Known { memory, trust });
        Ok(self)
    }

    /// Whether anything signed here can be believed, as far as anybody asked.
    pub(super) fn trusts(&self) -> bool {
        self.known.as_ref().is_none_or(|known| known.trust.holds())
    }

    /// Remember a change of the list of signers that was signed just now.
    pub(super) fn remember_signed(&self, body: &Body) -> Result<()> {
        let is_list = body.files.iter().any(|pin| pin.path == SIGNERS);
        match &self.known {
            Some(Known { memory, trust }) if is_list && body.kind == Kind::Audit => {
                memory.add(&self.repo, &self.report, trust, &body.digest()?)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn open_trust(&mut self) {
        self.mode = Mode::Trust(Shown::default());
    }

    /// What a key does while the box is open.
    pub(super) fn trust_key(&mut self, mut shown: Shown, key: KeyCode, ctrl: bool) -> Flow {
        let standing = self
            .known
            .as_ref()
            .map(|known| known.trust.standing.clone());
        let asks_number = matches!(standing, Some(Standing::Replaced | Standing::Behind(_)));
        let page = shown.height as isize;
        match key {
            KeyCode::Esc => return Flow::Stay,
            KeyCode::Down => shown.scroll(1),
            KeyCode::Up => shown.scroll(-1),
            KeyCode::PageDown => shown.scroll(page),
            KeyCode::PageUp => shown.scroll(-page),
            KeyCode::Char('y') if standing == Some(Standing::Unknown) => return self.accept(),
            // Typing it is work on purpose: a mistake here is what an attacker hopes for.
            KeyCode::Enter if asks_number => {
                let first = self.report.changes.first();
                if first.is_some_and(|first| first.digest == shown.typed.trim()) {
                    return self.accept();
                }
                let text =
                    "That is not the number of the first signature here. Nothing was changed.";
                self.message = Some((RED, text.to_owned()));
            }
            KeyCode::Backspace if asks_number => {
                shown.typed.pop();
            }
            KeyCode::Char(c) if asks_number && !ctrl => shown.typed.push(c),
            _ if asks_number || standing == Some(Standing::Unknown) => {}
            _ => return Flow::Stay,
        }
        self.mode = Mode::Trust(shown);
        Flow::Stay
    }

    fn accept(&mut self) -> Flow {
        let Some(known) = &self.known else {
            return Flow::Stay;
        };
        match known.memory.accept(&self.repo, &self.report) {
            Ok(()) => Flow::Trusted,
            Err(err) => {
                self.message = Some((RED, format!("{err:#}")));
                Flow::Stay
            }
        }
    }

    /// The keys for the box.
    pub(super) fn trust_keys(&self) -> &'static str {
        match self.known.as_ref().map(|known| &known.trust.standing) {
            Some(Standing::Unknown) => {
                " y a maintainer gave me this number, so trust it, esc look around without signing"
            }
            Some(Standing::Replaced | Standing::Behind(_)) if !self.report.changes.is_empty() => {
                " esc look around without signing, or type the first number here and press enter to trust it"
            }
            _ => " esc to leave",
        }
    }

    pub(super) fn draw_trust(&mut self, frame: &mut Frame) {
        let (Mode::Trust(shown), Some(known)) = (&mut self.mode, &self.known) else {
            return;
        };
        let (title, color) = match &known.trust.standing {
            Standing::Unsigned | Standing::Trusted(0) => (" the signers here ", ACCENT),
            Standing::Trusted(_) => (" who may sign has changed ", AMBER),
            Standing::Unknown => (" do you know these signers? ", AMBER),
            Standing::Replaced | Standing::Behind(_) => (" do not trust this ", RED),
        };
        let mut lines: Vec<Line> = Vec::new();
        for (row, text) in known.trust.rows(&self.report) {
            lines.push(match row {
                Row::Text => text.into(),
                Row::Heading => text.bold().fg(ACCENT).into(),
                Row::Added => text.fg(GREEN).into(),
                Row::Removed => text.bold().fg(color).into(),
            });
        }
        let asks_number = matches!(
            known.trust.standing,
            Standing::Replaced | Standing::Behind(_)
        );
        if asks_number && !self.report.changes.is_empty() {
            let asked = "To trust it anyway, the first number here: ".fg(MUTED);
            let typed = visible_line(&shown.typed).into();
            lines.extend([Line::default(), vec![asked, typed, "▏".fg(ACCENT)].into()]);
        }
        let screen = frame.area();
        let width = screen.width.saturating_sub(4).min(100);
        let lines = lines.iter();
        let lines: Vec<Line> = lines
            .flat_map(|line| wrap(line, 2, width.saturating_sub(4)))
            .collect();
        let height = lines
            .len()
            .min(usize::from(screen.height.saturating_sub(4)));
        let area = screen.centered(
            Constraint::Length(width),
            Constraint::Length(height as u16 + 2),
        );
        shown.height = usize::from(area.height.saturating_sub(2)).max(1);
        let last = lines.len().saturating_sub(shown.height);
        // What is typed stays in view.
        shown.top = if shown.typed.is_empty() {
            shown.top.min(last)
        } else {
            last
        };
        let title = match last {
            0 => title.to_owned(),
            _ => format!("{title}↑ ↓ for more "),
        };
        let block = pane(title, color).padding(Padding::horizontal(1));
        frame.render_widget(Clear, area);
        let lines = lines.into_iter().skip(shown.top).take(shown.height);
        let lines: Vec<Line> = lines.collect();
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }
}
