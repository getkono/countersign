//! Who may sign for what, and changing that: choose somebody, look at the edit, write it.

use countersign_core::signers::{Signers, Step, plan};

use super::*;

/// What the box asks for.
#[derive(Clone)]
pub(super) enum Ask {
    /// A name and a key.
    Add,
    /// The areas of this person.
    Limit(String),
    /// The last day of this key.
    Until(String),
}

/// The list while it is open.
pub(super) struct Board {
    /// Each row with whose it is and, when it is about one, the key.
    rows: Vec<(String, Option<String>, Line<'static>)>,
    list: List,
    ask: Option<(Ask, String)>,
}

const ADDING: &str = "\
A name, a space, and a key: the path of its file, or all of its `.pub` line.
Whoever is on the list already gets one more key.";

const LIMITING: &str = "\
The areas of config.toml they may sign for, with commas between them.
Leave it empty to let them sign for everything.";

const ENDING: &str = "\
The last day on which this key signs, in UTC, like 2027-03-31.
Leave it empty for none.";

impl Board {
    /// Whether it waits for something to be typed.
    pub(super) fn asks(&self) -> bool {
        self.ask.is_some()
    }
}

impl App {
    /// Show the list of signers as it is written.
    pub(super) fn open_signers(&mut self) {
        let text = audit::read(&self.repo, SIGNERS);
        let signers = match text.and_then(|text| Signers::parse(&text)) {
            Ok(signers) => signers,
            Err(err) => {
                self.message = Some((RED, format!("{err:#}")));
                return;
            }
        };
        let mut rows = Vec::new();
        for (name, signer) in signers.people() {
            let only = signer
                .only
                .as_ref()
                .map(|only| visible_line(&only.join(", ")));
            let only = only.map_or("signs for everything".to_owned(), |only| {
                format!("signs only for {only}")
            });
            let line = Line::from(vec![
                format!(" {}", visible_line(name)).bold().fg(ACCENT),
                format!("  {only}").fg(MUTED),
            ]);
            rows.push((name.to_owned(), None, line));
            let active = signer.keys.iter().map(|key| (key, false));
            for (key, retired) in active.chain(signer.retired.iter().map(|key| (key, true))) {
                let old = key.rule().is_some_and(|kind| kind.is_deprecated(today()));
                let (key, kind) = (key.fingerprint(), key.kind());
                let line = if let Some(last) = signers.until(key) {
                    let text = format!("   {key}  {kind}  until {last}");
                    if signers.is_over(key, today()) {
                        text.fg(RED)
                    } else if old {
                        format!("{text}, deprecated").fg(AMBER)
                    } else {
                        text.into()
                    }
                } else if retired {
                    format!("   {key}  {kind}  retired").fg(MUTED)
                } else {
                    format!("   {key}  {kind}").into()
                };
                rows.push((name.to_owned(), Some(key.to_owned()), line.into()));
            }
        }
        self.mode = Mode::Signers(Board {
            rows,
            list: List::default(),
            ask: None,
        });
    }

    /// What a key does while the list is open.
    pub(super) fn signers_key(&mut self, mut board: Board, key: KeyCode, ctrl: bool) {
        if let Some((ask, mut typed)) = board.ask.take() {
            match key {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    match answer(&ask, &typed) {
                        Ok(step) => return self.confirm_step(&step, board),
                        Err(err) => self.message = Some((RED, format!("{err:#}"))),
                    }
                    board.ask = Some((ask, typed));
                }
                _ => {
                    match key {
                        KeyCode::Backspace => {
                            typed.pop();
                        }
                        KeyCode::Char(c) if !ctrl => typed.push(c),
                        _ => {}
                    }
                    board.ask = Some((ask, typed));
                }
            }
            self.mode = Mode::Signers(board);
            return;
        }
        let chosen = board.rows.get(board.list.at);
        let (name, chosen) = chosen.map_or((String::new(), None), |(name, key, _)| {
            (name.clone(), key.clone())
        });
        let who = chosen.unwrap_or_else(|| name.clone());
        match key {
            KeyCode::Esc | KeyCode::Char('q' | 'h' | 'S') | KeyCode::Left => return,
            KeyCode::Char('a') => board.ask = Some((Ask::Add, String::new())),
            KeyCode::Char('l') => board.ask = Some((Ask::Limit(name), String::new())),
            KeyCode::Char('u') => board.ask = Some((Ask::Until(who), String::new())),
            KeyCode::Char('r') => return self.confirm_step(&Step::Retire(who), board),
            KeyCode::Char('d') => return self.confirm_step(&Step::Drop(who), board),
            KeyCode::Char('t') => return self.open_trust(),
            _ => {
                board.list.key(key, board.rows.len());
            }
        }
        self.mode = Mode::Signers(board);
    }

    /// Show the edit for `step`, or say why there is none.
    fn confirm_step(&mut self, step: &Step, board: Board) {
        self.mode = match plan(&self.repo, step) {
            Ok(change) => Mode::Confirm(Confirm::new(change)),
            Err(err) => {
                self.message = Some((RED, format!("{err:#}")));
                Mode::Signers(board)
            }
        };
    }

    pub(super) fn draw_signers(&mut self, frame: &mut Frame) {
        let Mode::Signers(board) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let rows = board.rows.len() as u16;
        // The last day comes at the end of a line, so it must not be cut off while there is room.
        let widest = board.rows.iter().map(|(.., line)| line.width() as u16 + 2);
        let width = widest.max().unwrap_or_default().max(90);
        let area = screen.centered(
            Constraint::Length(screen.width.min(width)),
            Constraint::Length((rows + 2).min(screen.height.saturating_sub(2))),
        );
        frame.render_widget(Clear, area);
        let block = pane(" who may sign ".to_owned(), ACCENT);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        board.list.fit(inner.height, board.rows.len());
        let shown = board.rows.iter().enumerate().skip(board.list.top);
        for (place, (index, (.., line))) in inner.rows().zip(shown) {
            frame.render_widget(cut_to(line.clone(), place.width), place);
            if index == board.list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
        if let Some((ask, typed)) = &board.ask {
            let (title, about, asks) = match ask {
                Ask::Add => (" Add a key ".to_owned(), ADDING, "Who? "),
                Ask::Limit(name) => {
                    let title = format!(" What {} signs for ", visible_line(name));
                    (title, LIMITING, "Areas? ")
                }
                Ask::Until(_) => (" The last day of a key ".to_owned(), ENDING, "Until? "),
            };
            draw_question(frame, title, ACCENT, about, asks, typed);
        }
    }
}

/// The step that was typed.
fn answer(ask: &Ask, typed: &str) -> Result<Step> {
    match ask {
        Ask::Add => {
            let (name, key) = typed
                .trim()
                .split_once(' ')
                .context("type a name and a key")?;
            Ok(Step::Add {
                name: name.to_owned(),
                key: Key::named(key)?,
                only: None,
                until: None,
            })
        }
        Ask::Until(who) => {
            let typed = typed.trim();
            let last = (!typed.is_empty()).then(|| typed.parse());
            Ok(Step::Until {
                who: who.clone(),
                last: last.transpose().context("type a day like 2027-03-31")?,
            })
        }
        Ask::Limit(name) => {
            let areas = typed
                .split(',')
                .map(str::trim)
                .filter(|area| !area.is_empty());
            let areas: Vec<String> = areas.map(str::to_owned).collect();
            Ok(Step::Limit {
                name: name.clone(),
                only: (!areas.is_empty()).then_some(areas),
            })
        }
    }
}
