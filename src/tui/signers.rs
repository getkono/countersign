//! Who may sign for what, and changing that: choose somebody, look at the edit, write it.

use countersign_core::signers::{Signers, Step, plan, switch_key};

use super::action::on_typing;
use super::tier::Wish;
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
    /// The file of a key for the one that signs here.
    Rotate,
}

/// The list while it is open.
pub(super) struct Board {
    /// Each row with whose it is and, when it is about one, the key.
    rows: Vec<(String, Option<String>, Line<'static>)>,
    list: List,
    ask: Option<(Ask, String)>,
    /// The file it is from.
    pub(super) about: Option<About>,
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

const ROTATING: &str = "\
The file of your new key, public or private half. It takes the place
of the one you sign with here, which then signs nothing new.

The new key has to sign something first, to see that it works.";

impl Board {
    /// Whether it waits for something to be typed.
    pub(super) fn asks(&self) -> bool {
        self.ask.is_some()
    }

    pub(super) fn on_key(&self, key: KeyCode, ctrl: bool) -> Option<Action> {
        if self.asks() {
            return on_typing(key, ctrl);
        }
        match key {
            KeyCode::Esc | KeyCode::Char('q' | 'h' | 'S') | KeyCode::Left => Some(Action::Close),
            KeyCode::Char('a') => Some(Action::Add),
            KeyCode::Char('l') => Some(Action::Limit),
            KeyCode::Char('u') => Some(Action::Until),
            KeyCode::Char('r') => Some(Action::Retire),
            KeyCode::Char('d') => Some(Action::Drop),
            KeyCode::Char('R') => Some(Action::Rotate),
            KeyCode::Char('c') => Some(Action::Keep),
            KeyCode::Char('t') => Some(Action::Trust),
            key => self.list.by(key).map(Action::Move),
        }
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
            about: self.about(SIGNERS),
        });
    }

    /// What `action` does while the list is open.
    pub(super) fn in_signers(&mut self, mut board: Board, action: Action) -> Flow {
        if let Some((ask, mut typed)) = board.ask.take() {
            match action {
                Action::Close => {
                    self.mode = Mode::Signers(board);
                    return Flow::Stay;
                }
                Action::Accept if matches!(ask, Ask::Rotate) => {
                    let file = key_path(&typed);
                    board.ask = Some((ask, typed));
                    self.mode = Mode::Signers(board);
                    return match file {
                        Ok(file) => Flow::Rotate(file),
                        Err(err) => {
                            self.message = Some((RED, format!("{err:#}")));
                            Flow::Stay
                        }
                    };
                }
                Action::Accept => match answer(&ask, &typed) {
                    Ok(step) => {
                        self.confirm_step(step, board);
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
            board.ask = Some((ask, typed));
            self.mode = Mode::Signers(board);
            return Flow::Stay;
        }
        let chosen = board.rows.get(board.list.at);
        let (name, chosen) = chosen.map_or((String::new(), None), |(name, key, _)| {
            (name.clone(), key.clone())
        });
        let who = chosen.unwrap_or_else(|| name.clone());
        let ask = |ask| Some((ask, String::new()));
        match action {
            Action::Close => return Flow::Stay,
            Action::Add => board.ask = ask(Ask::Add),
            Action::Limit => board.ask = ask(Ask::Limit(name)),
            Action::Until => board.ask = ask(Ask::Until(who)),
            Action::Rotate => board.ask = ask(Ask::Rotate),
            Action::Retire | Action::Drop => {
                let step = if action == Action::Drop {
                    Step::Drop(who)
                } else {
                    Step::Retire(who)
                };
                self.confirm_step(step, board);
                return Flow::Stay;
            }
            Action::Keep if self.open_keep(&who) => return Flow::Stay,
            Action::Trust => {
                self.open_trust();
                return Flow::Stay;
            }
            Action::Move(by) => board.list.step(by, board.rows.len()),
            _ => {}
        }
        self.mode = Mode::Signers(board);
        Flow::Stay
    }

    /// Show the edit that puts a new key in the place of the one that signs here, or say why there is none.
    /// The file of the new key can be typed again then.
    pub fn rotate(&mut self, step: Result<Step>) {
        match (step, std::mem::replace(&mut self.mode, Mode::Browse)) {
            (Ok(step), Mode::Signers(mut board)) => {
                board.ask = None;
                self.confirm_step(step, board);
            }
            (Err(err), mode) => {
                self.message = Some((RED, format!("{err:#}")));
                self.mode = mode;
            }
            (Ok(_), mode) => self.mode = mode,
        }
    }

    /// Sign with the new key from now on, when the list that has it in the place of the old one is signed. Says
    /// whether that is so now.
    ///
    /// `asked` is the file of --key. It is forgotten when its key is the retired one, and stays otherwise, as
    /// somebody asked for that key.
    pub fn switch_key(&mut self, asked: &mut Option<PathBuf>) -> bool {
        let signers = &self.report.signers;
        let (color, text) = match switch_key(&self.repo, signers) {
            Ok(None) => return false,
            Ok(Some(file)) => {
                // One that cannot be read stays too, so that signing says so and uses no other key.
                asked.take_if(|asked| {
                    Key::read(asked).is_ok_and(|key| signers.is_retired(key.fingerprint()))
                });
                let file = visible_line(&file.display().to_string());
                let text = match asked {
                    Some(_) => format!("From now on you sign with {file} here without --key."),
                    None => format!("From now on you sign with {file} here."),
                };
                (None, text)
            }
            Err(err) => (Some(RED), format!("{err:#}")),
        };
        let (was, said) = self.message.take().unwrap_or((GREEN, String::new()));
        self.message = Some((
            color.unwrap_or(was),
            format!("{said} {text}").trim().to_owned(),
        ));
        color.is_none()
    }

    /// Show the edit for `step`, or say why there is none.
    fn confirm_step(&mut self, step: Step, board: Board) {
        self.mode = match plan(&self.repo, &step) {
            Ok(change) => {
                let about = board.about.into_iter().collect();
                Mode::Confirm(Confirm::new(change, Wish::Signers(step), about))
            }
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
                Ask::Rotate => (" Rotate your key ".to_owned(), ROTATING, "File? "),
            };
            draw_question(frame, title, ACCENT, about, asks, typed);
        }
    }
}

/// The file that was typed, where `~/` is the home folder as in a shell.
fn key_path(typed: &str) -> Result<PathBuf> {
    let typed = typed.trim();
    if typed.is_empty() {
        bail!("type the path of a key");
    }
    let Some(rest) = typed.strip_prefix("~/") else {
        return Ok(typed.into());
    };
    let home = std::env::home_dir().context("the home folder is not known")?;
    Ok(home.join(rest))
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
        Ask::Rotate => bail!("the new key has to be tried out first"),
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
