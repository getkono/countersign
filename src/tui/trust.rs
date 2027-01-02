//! Whether the signers here are those this computer knows: said before anything else, and settled on the spot.

use countersign_core::config::Row;
use countersign_core::trust::{Memory, Standing, Trust};

use super::action::on_typing;
use super::*;

/// What the review knows about the signers besides what the repository says.
pub(super) struct Known {
    memory: Memory,
    pub(super) trust: Trust,
}

impl Known {
    pub(super) fn memory(&self) -> Memory {
        self.memory.clone()
    }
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

    /// Say what is new about the signers once, although `old` may have been read after that became known.
    /// Returns why the box about it, when it `was_open`, has to close.
    pub(super) fn keep_trust(&mut self, old: &Self, was_open: bool) -> Option<&'static str> {
        let trust = |app: &Self| app.known.as_ref().map(|known| known.trust.clone());
        let list = |app: &Self| -> Vec<String> {
            let changes = app.report.changes.iter();
            changes.map(|change| change.digest.clone()).collect()
        };
        let (was, is) = (trust(old), trust(self));
        let is_news = matches!(
            std::mem::replace(&mut self.mode, Mode::Browse),
            Mode::Trust(_)
        );
        let is_waiting = was_open || old.is_news;
        // A change that was looked up is no news for the next look, and here it is still to be read.
        let holds = |trust: &Option<Trust>| {
            let standing = trust.as_ref().map(|trust| &trust.standing);
            matches!(standing, Some(Standing::Trusted(_)))
        };
        let is_same = list(old) == list(self);
        if is_waiting && is_same && (was == is || holds(&was) && holds(&is)) {
            if let (Some(known), Some(was)) = (&mut self.known, was) {
                known.trust = was;
            }
            self.is_news = old.is_news;
            return None;
        }
        self.is_news = is_news && (is_waiting || was != is);
        let why = if is_same {
            "What this computer knows of the signers changed"
        } else {
            "The list of who may sign changed"
        };
        was_open.then_some(why)
    }

    pub(super) fn open_trust(&mut self) {
        self.is_news = false;
        self.mode = Mode::Trust(Shown::default());
    }

    /// Whether the number of the first signature has to be typed to trust these signers.
    fn asks_number(&self) -> bool {
        let standing = self.known.as_ref().map(|known| &known.trust.standing);
        matches!(standing, Some(Standing::Replaced | Standing::Behind(_)))
    }

    /// Whether a plain yes is enough for that.
    fn asks_yes(&self) -> bool {
        let standing = self.known.as_ref().map(|known| &known.trust.standing);
        standing == Some(&Standing::Unknown)
    }

    /// What a key means while the box is open.
    pub(super) fn on_trust_key(&self, shown: &Shown, key: KeyCode, ctrl: bool) -> Option<Action> {
        let page = shown.height as isize;
        match key {
            KeyCode::Down => Some(Action::Scroll(1)),
            KeyCode::Up => Some(Action::Scroll(-1)),
            KeyCode::PageDown => Some(Action::Scroll(page)),
            KeyCode::PageUp => Some(Action::Scroll(-page)),
            key if self.asks_number() => on_typing(key, ctrl),
            KeyCode::Esc => Some(Action::Close),
            key if self.asks_yes() => (key == KeyCode::Char('y')).then_some(Action::Yes),
            _ => Some(Action::Close),
        }
    }

    /// What `action` does while the box is open.
    pub(super) fn in_trust(&mut self, mut shown: Shown, action: Action) -> Flow {
        let asks_number = self.asks_number();
        match action {
            Action::Close => return Flow::Stay,
            Action::Scroll(by) => shown.scroll(by),
            Action::Yes if self.asks_yes() => return self.accept(),
            // Typing it is work on purpose: a mistake here is what an attacker hopes for.
            Action::Accept if asks_number => {
                let first = self.report.changes.first();
                if first.is_some_and(|first| first.digest == shown.typed.trim()) {
                    return self.accept();
                }
                let text =
                    "That is not the number of the first signature here. Nothing was changed.";
                self.message = Some((RED, text.to_owned()));
            }
            Action::Erase if asks_number => {
                shown.typed.pop();
            }
            Action::Type(c) if asks_number => shown.typed.push(c),
            _ => {}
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
