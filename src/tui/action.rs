//! Everything a key, a click or a button can do, and the states of the review in which it does something.
//!
//! Input is only translated here, by state. `App::apply` is the one place where an action happens, and one
//! that means nothing in the state it comes in changes nothing.

use super::tier::on_tier_key;
use super::*;

/// What the review is doing, which decides what a key means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Going through the files.
    Tree,
    /// Reading an open file.
    File,
    /// Choosing from the outline of the open file.
    Outline,
    Help,
    Version,
    /// Typing why a file is waived, or its last audit withdrawn.
    Reason,
    /// Choosing a place to go to.
    Pick,
    /// Reading what defines a name.
    Define,
    /// Typing a note.
    Note,
    /// Choosing a tier.
    Tier,
    /// Looking at an edit before it is written.
    Confirm,
    /// Looking at who may sign.
    Signers,
    /// Choosing which records of a retired key still count.
    Keep,
    /// Typing a change of the signers, or a commit whose records are kept.
    Ask,
    /// Looking at whether the signers are known here.
    Trust,
    /// Choosing a version to compare with.
    Versions,
    /// Typing what to look for.
    Search,
    History,
    /// Reading what changed between two versions in the history.
    Difference,
    /// Asked whether to quit with marks that are not signed.
    Leave,
    /// Told why something that was open closed by itself.
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// End the review at once, whatever is open.
    Stop,
    /// End the review, but ask first when something is marked.
    Quit,
    /// Leave what is open without doing anything.
    Close,
    /// Do what is chosen or typed.
    Accept,
    /// Agree to what is asked.
    Yes,
    Type(char),
    Erase,
    /// Choose the row or line this many further down.
    Move(isize),
    /// Show what is this many rows further down.
    Scroll(isize),
    /// Take this row of the list that is open.
    Choose(usize),

    /// Open a file, or open or close a folder.
    Open,
    /// Open a file or folder, or go into a folder that is open.
    Into,
    /// Close a folder, or go to the one above.
    Out,
    OpenAll,
    CloseAll,
    /// Go to this row of the tree, and open it when it was selected already.
    Select(usize),
    ScrollTree(isize),
    /// Whether the arrows stop at every file.
    Every,
    /// Go to the next or previous one of what the state is about: a file to review, something found, a
    /// problem.
    Seek {
        forward: bool,
    },

    /// Open the fold on this line, or go to where the chosen name is defined.
    Follow,
    /// Go to where the name at this cell of the text is defined, when it was chosen already. Or else choose it.
    Point {
        row: usize,
        column: usize,
    },
    Name {
        forward: bool,
    },
    Change {
        forward: bool,
    },
    /// Show this line, counted from 0 with those that were taken out.
    Line(usize),
    Uses,
    /// Show what defines the chosen name.
    Define,
    /// Choose the name at this cell of the text, and show what defines it.
    DefineAt {
        row: usize,
        column: usize,
    },
    Outline,
    MoveOutline(isize),
    Fold,
    Note,
    Aside,
    ScrollAside(isize),
    Swap,

    Back,
    Whole,
    Split,
    Search,
    Audit,
    Waive,
    Withdraw,
    /// Take back what was done last, or do it again.
    Undo,
    Redo,
    Sign,
    Tier {
        all: bool,
    },
    Versions,
    History,
    Signers,
    Trust,
    Notes,
    Help,
    Version,
    Reload,
    Edit,

    /// Put the file or folder in this tier.
    Set(Tier),
    /// Delete the chosen note.
    Delete,
    /// Add a key to the signers, limit one, give one a last day, retire or drop one, or put another in the
    /// place of the one that signs here.
    Add,
    Limit,
    Until,
    Retire,
    Drop,
    Rotate,
    /// Choose which records of a retired key still count.
    Keep,
    /// Whether the chosen record does.
    Toggle,
    /// Type a commit, whose records do.
    InCommit,
    /// Whether the history is that of everything, or whether all records still count.
    All,
    /// Compare from the chosen version.
    From,
}

impl App {
    pub fn state(&self) -> State {
        match &self.mode {
            Mode::Browse if !self.reading => State::Tree,
            Mode::Browse if self.outlining => State::Outline,
            Mode::Browse => State::File,
            Mode::Help(_) => State::Help,
            Mode::Version => State::Version,
            Mode::Reason(_) => State::Reason,
            Mode::Pick(_) => State::Pick,
            Mode::Define(_) => State::Define,
            Mode::Note(_) => State::Note,
            Mode::Tier(_) => State::Tier,
            Mode::Confirm(_) => State::Confirm,
            Mode::Signers(board) if board.asks() => State::Ask,
            Mode::Signers(_) => State::Signers,
            Mode::Keep(open) if open.asks() => State::Ask,
            Mode::Keep(_) => State::Keep,
            Mode::Trust(_) => State::Trust,
            Mode::Versions(_) => State::Versions,
            Mode::Search(_) => State::Search,
            Mode::History(view) if view.is_difference() => State::Difference,
            Mode::History(_) => State::History,
            Mode::Leave => State::Leave,
            Mode::Closed(_) => State::Closed,
        }
    }

    /// What a key means in this state.
    pub(super) fn on_key(&self, key: KeyEvent) -> Option<Action> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let key = key.code;
        if ctrl && key == KeyCode::Char('c') {
            return Some(Action::Stop);
        }
        // Never `y` or anything else that answers what is open.
        if ctrl && matches!(key, KeyCode::Char('z' | 'y')) && !matches!(self.mode, Mode::Browse) {
            return None;
        }
        match &self.mode {
            Mode::Browse if ctrl => self.on_ctrl(key),
            Mode::Browse => self.on_browse_key(key),
            Mode::Help(_) => Some(match key {
                KeyCode::Char('j') | KeyCode::Down | KeyCode::PageDown => Action::Scroll(1),
                KeyCode::Char('k') | KeyCode::Up | KeyCode::PageUp => Action::Scroll(-1),
                _ => Action::Close,
            }),
            Mode::Version => Some(Action::Close),
            // Whoever was typing when it closed is still at it, so only this key leaves it.
            Mode::Closed(_) => (key == KeyCode::Esc).then_some(Action::Close),
            Mode::Leave if key == KeyCode::Char('y') => Some(Action::Yes),
            Mode::Leave => Some(Action::Close),
            Mode::Reason(_) | Mode::Note(_) => on_typing(key, ctrl),
            Mode::Search(_) => match key {
                KeyCode::Down => Some(Action::Seek { forward: true }),
                KeyCode::Up => Some(Action::Seek { forward: false }),
                key => on_typing(key, ctrl),
            },
            Mode::Pick(pick) => pick.on_key(key),
            Mode::Define(open) => open.on_key(key, ctrl),
            Mode::Tier(_) => on_tier_key(key),
            Mode::Confirm(confirm) => confirm.on_key(key),
            Mode::Signers(board) => board.on_key(key, ctrl),
            Mode::Keep(open) => open.on_key(key, ctrl),
            Mode::Trust(shown) => self.on_trust_key(shown, key, ctrl),
            Mode::Versions(open) => open.on_key(key),
            Mode::History(view) => view.on_key(key),
        }
    }

    fn on_ctrl(&self, key: KeyCode) -> Option<Action> {
        match key {
            KeyCode::Char('d') => Some(Action::Scroll(self.page() / 2)),
            KeyCode::Char('u') => Some(Action::Scroll(-self.page() / 2)),
            KeyCode::Char('o') | KeyCode::Backspace => Some(Action::Back),
            KeyCode::Char('w') => Some(Action::Swap),
            KeyCode::Char('f') => Some(Action::Search),
            KeyCode::Char('z') => Some(Action::Undo),
            KeyCode::Char('y') => Some(Action::Redo),
            _ => None,
        }
    }

    fn on_browse_key(&self, key: KeyCode) -> Option<Action> {
        let state = self.state();
        if state == State::Outline {
            match key {
                KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => {
                    return Some(Action::Accept);
                }
                KeyCode::Esc | KeyCode::Char('o' | 'h' | 'q') | KeyCode::Left => {
                    return Some(Action::Close);
                }
                _ => {
                    if let Some(by) = self.outline_list.by(key) {
                        return Some(Action::Move(by));
                    }
                }
            }
        }
        let page = self.page();
        let of_state = match key {
            _ if state == State::Tree => match key {
                KeyCode::Char('q') => Action::Quit,
                KeyCode::Char(' ') | KeyCode::Enter => Action::Open,
                KeyCode::Char('l') | KeyCode::Right => Action::Into,
                KeyCode::Char('h') | KeyCode::Left => Action::Out,
                KeyCode::Char('E') => Action::OpenAll,
                KeyCode::Char('z') => Action::CloseAll,
                _ => return on_any_key(key, page),
            },
            KeyCode::Char('o') => Action::Outline,
            KeyCode::Char('|') => Action::Aside,
            KeyCode::Char('m') => Action::Note,
            KeyCode::Char('u') => Action::Uses,
            KeyCode::Char('p') => Action::Define,
            KeyCode::Tab => Action::Name { forward: true },
            KeyCode::BackTab => Action::Name { forward: false },
            KeyCode::Char(' ') => Action::Scroll(page),
            KeyCode::Char('z') => Action::Fold,
            KeyCode::Enter => Action::Follow,
            KeyCode::Esc | KeyCode::Char('h' | 'q') | KeyCode::Left => Action::Close,
            _ => return on_any_key(key, page),
        };
        Some(of_state)
    }

    /// What a turn of the wheel or, with 0, a click at `at` means in this state.
    pub(super) fn on_mouse(&self, at: Position, by: isize) -> Option<Action> {
        let wheel = by != 0;
        match &self.mode {
            Mode::Browse => self.on_browse_mouse(at, by),
            Mode::Pick(_) | Mode::Versions(_) if wheel => Some(Action::Move(by)),
            Mode::Pick(pick) => Some(pick.row_at(at).map_or(Action::Close, Action::Choose)),
            Mode::Define(_) if wheel => Some(Action::Scroll(by)),
            Mode::Define(open) => open.on_click(at),
            Mode::Versions(open) => Some(open.row_at(at).map_or(Action::Close, Action::Choose)),
            Mode::History(view) if view.is_difference() => {
                if wheel {
                    Some(Action::Scroll(by))
                } else {
                    self.button_at(at)
                }
            }
            Mode::History(_) if wheel => Some(Action::Move(by)),
            Mode::History(view) => view.row_at(at).map(Action::Choose),
            Mode::Keep(open) if open.asks() => None,
            Mode::Keep(_) if wheel => Some(Action::Move(by)),
            Mode::Keep(open) => open.row_at(at).map(Action::Choose),
            Mode::Tier(_) if wheel => None,
            Mode::Tier(choice) => choice.at(at).map(Action::Set),
            Mode::Confirm(_) | Mode::Trust(_) => wheel.then_some(Action::Scroll(by)),
            Mode::Help(_) if wheel => Some(Action::Scroll(by)),
            Mode::Help(_) | Mode::Version => Some(Action::Close),
            Mode::Closed(_) => (!wheel).then_some(Action::Close),
            // Only the keyboard answers these, so a stray click cannot lose what was typed or marked.
            Mode::Reason(_) | Mode::Note(_) | Mode::Signers(_) | Mode::Search(_) | Mode::Leave => {
                None
            }
        }
    }

    /// What a click with the right button at `at` means in this state.
    pub(super) fn on_right_click(&self, at: Position) -> Option<Action> {
        match &self.mode {
            Mode::Browse if self.preview_area.contains(at) => Some(Action::DefineAt {
                row: usize::from(at.y - self.preview_area.y),
                column: usize::from(at.x - self.preview_area.x),
            }),
            // All is about the file with the keys, so the other one gets them first.
            Mode::Browse if self.aside_area.contains(at) => Some(Action::Swap),
            Mode::Define(open) => open.on_click(at),
            _ => None,
        }
    }

    /// What a click on something that can be clicked does, outside of the text and the lists.
    fn button_at(&self, at: Position) -> Option<Action> {
        let mut buttons = self.buttons.iter();
        let button = buttons.find(|(area, _)| area.contains(at));
        button.map(|(_, action)| *action)
    }

    fn on_browse_mouse(&self, at: Position, by: isize) -> Option<Action> {
        let wheel = by != 0;
        let row_in = |area: Rect| usize::from(at.y - area.y);
        if self.outline_area.contains(at) {
            let row = self.outline_list.top + row_in(self.outline_area);
            return Some(if wheel {
                Action::MoveOutline(by)
            } else {
                Action::Choose(row)
            });
        }
        if self.aside_area.contains(at) {
            return Some(if wheel {
                Action::ScrollAside(by)
            } else {
                Action::Swap
            });
        }
        let in_tree = self.tree_area.contains(at);
        let in_preview = self.preview_area.contains(at);
        if wheel {
            return if in_tree {
                Some(Action::ScrollTree(by))
            } else {
                in_preview.then_some(Action::Scroll(by))
            };
        }
        if let Some(action) = self.button_at(at) {
            return Some(action);
        }
        if in_tree {
            let row = self.top + row_in(self.tree_area);
            return self.rows().get(row).copied().map(Action::Select);
        }
        in_preview.then(|| Action::Point {
            row: row_in(self.preview_area),
            column: usize::from(at.x - self.preview_area.x),
        })
    }

    /// Do `action`, or nothing when it means nothing in this state.
    pub fn apply(&mut self, action: Action) -> Flow {
        if action == Action::Stop {
            return Flow::Quit;
        }
        // Whatever is open is put back unless the action ends it.
        let flow = match std::mem::replace(&mut self.mode, Mode::Browse) {
            Mode::Browse => self.browse(action),
            Mode::Help(top) => {
                self.mode = match action {
                    Action::Close => Mode::Browse,
                    Action::Scroll(by) => {
                        let by = by.clamp(i16::MIN.into(), i16::MAX.into());
                        Mode::Help(top.saturating_add_signed(by as i16))
                    }
                    _ => Mode::Help(top),
                };
                Flow::Stay
            }
            still @ (Mode::Version | Mode::Closed(_)) => {
                if action != Action::Close {
                    self.mode = still;
                }
                Flow::Stay
            }
            Mode::Leave => match action {
                Action::Yes => Flow::Quit,
                Action::Close => Flow::Stay,
                _ => {
                    self.mode = Mode::Leave;
                    Flow::Stay
                }
            },
            Mode::Reason(asked) => self.in_reason(asked, action),
            Mode::Pick(pick) => self.in_pick(pick, action),
            Mode::Define(open) => self.in_definition(open, action),
            Mode::Note(draft) => self.in_note(draft, action),
            Mode::Tier(choice) => self.in_tier(choice, action),
            Mode::Confirm(confirm) => self.in_confirm(confirm, action),
            Mode::Signers(board) => self.in_signers(board, action),
            Mode::Keep(open) => self.in_keep(open, action),
            Mode::Trust(shown) => self.in_trust(shown, action),
            Mode::Versions(open) => self.in_versions(open, action),
            Mode::Search(search) => self.in_search(search, action),
            Mode::History(view) => self.in_history(view, action),
        };
        // What came up about the signers while something else was open.
        if flow == Flow::Stay && matches!(self.mode, Mode::Browse) && self.is_news {
            self.open_trust();
        }
        flow
    }

    /// Do `action` while nothing is open over the files.
    fn browse(&mut self, action: Action) -> Flow {
        let state = self.state();
        let in_tree = state == State::Tree;
        match action {
            Action::Quit if self.marked() == 0 => return Flow::Quit,
            Action::Quit => self.mode = Mode::Leave,
            Action::Close if state == State::Outline => self.outlining = false,
            Action::Close if !in_tree => {
                self.reading = false;
                self.follow = true;
            }
            Action::Accept if state == State::Outline => self.accept_outline(),
            Action::Choose(row) if !in_tree => self.choose_outline(row),
            Action::Move(by) => match state {
                State::Tree => self.step(by),
                State::Outline => self.move_outline(by),
                _ => self.move_by(by),
            },
            Action::Scroll(by) => self.scroll(by),

            Action::Open if in_tree => self.activate(),
            Action::Into if in_tree => {
                let node = &self.nodes[self.selected];
                if node.file.is_none() && node.open {
                    self.step(1);
                } else {
                    self.activate();
                }
            }
            Action::Out if in_tree => {
                let node = &mut self.nodes[self.selected];
                if node.file.is_none() && node.open {
                    node.open = false;
                } else if let Some(parent) = node.parent {
                    self.select(parent);
                }
            }
            Action::OpenAll if in_tree => self.nodes.iter_mut().for_each(|node| node.open = true),
            Action::CloseAll if in_tree => {
                self.nodes.iter_mut().for_each(|node| node.open = false);
                while let Some(parent) = self.nodes[self.selected].parent {
                    self.select(parent);
                }
            }
            Action::Select(index) if in_tree && index < self.nodes.len() => {
                let again = index == self.selected;
                self.select(index);
                if again || self.nodes[index].file.is_none() {
                    self.activate();
                }
            }
            Action::ScrollTree(by) if in_tree => {
                self.top = self.top.saturating_add_signed(by);
                self.follow = false;
            }
            Action::Every => {
                self.every = !self.every;
                let text = if self.every {
                    "The arrows stop at every file and folder now."
                } else {
                    "The arrows pass over what is not reviewed."
                };
                self.message = Some((MUTED, text.to_owned()));
            }
            Action::Seek { forward } => self.seek(forward, false),

            Action::Follow if !in_tree => {
                if !self.text().is_some_and(|text| text.unfold()) {
                    self.go_to_definition();
                }
            }
            Action::Point { row, column } if self.current().is_some() => {
                if self.reading && self.point_at_name(row, column) {
                    self.go_to_definition();
                }
                self.reading = true;
            }
            Action::Name { forward } if !in_tree => self.next_name(forward),
            Action::Change { forward } => {
                self.load();
                if let Some(message) = to_change(self.text(), forward) {
                    self.message = Some(message);
                }
            }
            Action::Line(line) => {
                if let Some(text) = self.text() {
                    text.show(line);
                }
            }
            Action::Uses if !in_tree => self.list_uses(),
            Action::Define if !in_tree => self.define(),
            Action::DefineAt { row, column } if self.current().is_some() => {
                self.point_at_name(row, column);
                self.define_picked();
            }
            Action::Outline if !in_tree => self.open_outline(),
            Action::MoveOutline(by) if !in_tree => self.move_outline(by),
            Action::Fold if !in_tree => self.toggle_folds(),
            Action::Note if !in_tree => self.write_note(),
            Action::Aside if !in_tree => self.toggle_aside(),
            Action::ScrollAside(by) if !in_tree => self.scroll_aside(by),
            Action::Swap => {
                if in_tree || !self.swap() {
                    let text = "Nothing is open beside this. In an open file, | does that.";
                    self.message = Some((AMBER, text.to_owned()));
                }
            }

            Action::Back => self.back(),
            Action::Whole => self.toggle_whole(),
            Action::Split => self.toggle_split(),
            Action::Search => self.open_search(),
            Action::Audit => self.audit(),
            Action::Waive => self.waive(),
            Action::Withdraw => self.withdraw(),
            Action::Undo => return self.undo(false),
            Action::Redo => return self.undo(true),
            Action::Sign => return self.ask_to_sign(),
            Action::Tier { all } => self.choose_tier(all),
            Action::Versions => self.choose_version(),
            Action::History => self.open_history(),
            Action::Signers => self.open_signers(),
            Action::Trust => self.open_trust(),
            Action::Notes => self.list_notes(),
            Action::Help => self.mode = Mode::Help(0),
            Action::Version => self.mode = Mode::Version,
            Action::Reload => return Flow::Reload,
            Action::Edit if self.editing().is_some() => return Flow::Edit,
            _ => {}
        }
        Flow::Stay
    }
}

/// Go to the next change in `text`, or the one before, or say why there is none.
pub(super) fn to_change(text: Option<&mut Text>, forward: bool) -> Option<(Color, String)> {
    let said = match text {
        Some(text) if text.has_changes() => {
            if text.change(forward) {
                return None;
            }
            let which = if forward { "after" } else { "before" };
            format!("No change {which} this line.")
        }
        _ => "No changes are marked here.".to_owned(),
    };
    Some((AMBER, said))
}

/// The keys that do the same beside the tree and in an open file.
fn on_any_key(key: KeyCode, page: isize) -> Option<Action> {
    let action = match key {
        KeyCode::Char('j') | KeyCode::Down => Action::Move(1),
        KeyCode::Char('k') | KeyCode::Up => Action::Move(-1),
        KeyCode::Char('g') | KeyCode::Home => Action::Move(isize::MIN),
        KeyCode::Char('G') | KeyCode::End => Action::Move(isize::MAX),
        KeyCode::PageDown => Action::Scroll(page),
        KeyCode::PageUp => Action::Scroll(-page),
        KeyCode::Char('J') => Action::Scroll(1),
        KeyCode::Char('K') => Action::Scroll(-1),
        KeyCode::Backspace => Action::Back,
        KeyCode::Char(key) => match key {
            '?' => Action::Help,
            'V' => Action::Version,
            'c' => Action::Change { forward: true },
            'C' => Action::Change { forward: false },
            'f' => Action::Whole,
            'n' => Action::Seek { forward: true },
            'N' => Action::Seek { forward: false },
            'M' => Action::Notes,
            'a' => Action::Audit,
            'w' => Action::Waive,
            'x' => Action::Withdraw,
            's' => Action::Sign,
            't' => Action::Tier { all: false },
            'T' => Action::Tier { all: true },
            'H' => Action::History,
            'b' => Action::Versions,
            'd' => Action::Split,
            '/' => Action::Search,
            'S' => Action::Signers,
            '.' => Action::Every,
            'r' => Action::Reload,
            'e' => Action::Edit,
            _ => return None,
        },
        _ => return None,
    };
    Some(action)
}

/// The keys while an answer is typed.
pub(super) fn on_typing(key: KeyCode, ctrl: bool) -> Option<Action> {
    match key {
        KeyCode::Esc => Some(Action::Close),
        KeyCode::Enter => Some(Action::Accept),
        KeyCode::Backspace => Some(Action::Erase),
        KeyCode::Char(c) if !ctrl => Some(Action::Type(c)),
        _ => None,
    }
}
