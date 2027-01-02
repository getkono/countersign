//! The tree on the left, what changed since the last audit on the right.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use countersign_core::audit::{self, Exact, File, Report, Version};
use countersign_core::config::{CONFIG, Config, SIGNERS, Tier};
use countersign_core::git::{Behind, Checkout, Repo, SUBMODULE, sha256};
use countersign_core::history::History;
use countersign_core::key::Key;
use countersign_core::notes::{self, Note};
use countersign_core::record::{self, Body, Kind, Pin};
use countersign_core::signers::{key_file, rotation, today};
use countersign_core::trust::Memory;
use countersign_core::visible::{GAP, visible_line, visible_path};
use countersign_core::watch::{self, Watch};
use karet_filetype::{IconStyle, chevron};
use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Clear, Padding, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState,
};

use crate::code::Name;
use crate::list::List;
use crate::preview::{Preview, change_rows, compared, config_effects, signer_effects, wrap};
use crate::text::{Around, Change, ROOM, Seen, Text};
use crate::version;

mod action;
mod define;
mod editor;
mod history;
mod keep;
mod names;
mod note;
mod outline;
mod panes;
mod search;
mod signers;
mod tier;
mod trust;
mod undo;
mod versions;

use action::to_change;
pub use action::{Action, State};
use define::Defined;
use history::View;
use keep::Keep;
use names::{Left, Names, Pick};
use note::Draft;
use outline::Before;
use panes::Aside;
use search::Search;
use signers::Board;
use tier::{Choice, Confirm};
use trust::{Known, Shown};
use undo::Undo;
use versions::Versions;

pub const ACCENT: Color = Color::Rgb(137, 180, 250);
pub const GREEN: Color = Color::Rgb(166, 209, 137);
pub const RED: Color = Color::Rgb(243, 139, 168);
pub const MUTED: Color = Color::Rgb(127, 132, 156);
pub const AMBER: Color = Color::Rgb(249, 226, 175);
pub const PEACH: Color = Color::Rgb(250, 179, 135);
pub const SELECTED: Color = Color::Rgb(49, 50, 68);

/// Rows a turn of the wheel moves by.
const WHEEL: isize = 3;

/// How long after a file came up by itself `a` does nothing. That is longer than a double press takes, and than
/// a key that is held down takes to repeat.
const DOUBLE: Duration = Duration::from_secs(1);

/// Beside the tree. An open file has `READING` instead.
const KEYS: &str = "\
# Files
↑ ↓  j k       choose, past what is not reviewed
→ l  enter     open a file or a folder
← h            close, or go to the folder above
n N            next, previous file to review
g G            first, last
c C            next, previous change in the file
E z            open, close all folders
.              choose any file, or pass over them again
t              change the tier of a file or folder
T              the tier of all that no nearer entry covers
b              compare with another version of the file
d              old and new side by side, or in one column
/ ctrl-f       find a path
H              who audited it when, and compare versions
r              read the checkout again now
e              open your editor at the file
M              all notes
ctrl-z ctrl-y  undo, redo
S              who may sign, and whether you trust them
V              the version, and how it was built
pgup pgdn      scroll the file beside the tree

# Mouse
Click a file, a folder, the text or a key below.
Click the scrollbar or the frame to go to a change.
Click a name with the right button to see what it is.
Hold shift to select text.";

const READING: &str = "\
# In an open file
↑ ↓  j k       a line up, down
J K            scroll
pgup pgdn      a page, also with space
g G            top, bottom
c C            next, previous change
f              mark what changed, or do not
z              fold function bodies, or open them
enter          open the fold on this line
tab shift-tab  choose the next, previous name
enter          go to where that is defined
p              see what it is, without going there
               (or click it with the right button)
u              list where it is used
ctrl-o         back to before the jump
               (or backspace)
o              the outline: the file scrolls along,
               enter to stay there, esc to go back,
               u to list where the name is used
m              write a note on this line
ctrl-z ctrl-y  undo, redo
e              open your editor at this line
b              compare with another version of the file
d              old and new side by side, or in one column
/ ctrl-f       find text
|              a second file beside this one, or not
ctrl-w         go to the other one
t              change the tier of this file
H              who audited it when, and compare versions
V              the version, and how it was built
← h  esc       back to the files";

const MEANINGS: &str = "\
# What you can say about a file
a  Audited: you read this version and vouch for
   it. Any later change needs review again.
   Then the next file to review comes up.
w  Waived: this version may ship although nobody
   audited it. You sign why. The next review
   still starts from the last audit.
x  Withdrawn: the last audit was wrong. That
   version blocks until it is audited again.
s  Sign what you marked. Until then nothing
   counts. Then commit .countersign/.

# Marks in the tree
✓ audited        ● changed since
↶ audited, but another version was later
~ waived         ◆ never audited
⊘ withdrawn      ✗ removed
! needs review, but never blocks a release
≡ generated, for other tools to review
· open, nobody has to read it
+ the same, new since the config changed
? undecided, blocks until you press t

# In the outline
■ public         □ for some, like pub(crate)
On the right: how many lines have that name.";

const WAIVING: &str = "\
Lets this exact version ship although nobody audited it. Your reason
is signed and kept with the records.

The file still counts as unread: its next review starts from the last
audit, not from here, and any later change needs review again.";

const WITHDRAWING: &str = "\
Takes back the last audit of this file, because it should not have
passed. That version blocks a release until somebody audits it again.
A waiver cannot bring it back.";

const GENERATED: &str = "\
A tool writes this file, so nobody signs it here.

A change in it can still change what you ship. Review the dependencies it pins instead, with a tool \
made for that, before you release.";

const CHANGED: &str =
    "This changed a moment ago. Look at it as it is now, then press the key again.";

struct Node {
    name: String,
    path: String,
    depth: usize,
    parent: Option<usize>,
    /// Index into the report, or `None` for a folder.
    file: Option<usize>,
    open: bool,
    locked: usize,
    waiting: usize,
    /// Whether anything here is for a person to review.
    reviewed: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum Mark {
    Audit,
    Waive(String),
}

enum Mode {
    Browse,
    /// The rows of the help scrolled past.
    Help(u16),
    Version,
    /// Why a file is waived, or its last audit withdrawn.
    Reason(Asked),
    /// Places to go to.
    Pick(Pick),
    /// What defines a name.
    Define(Box<Defined>),
    Note(Draft),
    /// Which tier the selected file or folder gets.
    Tier(Choice),
    /// Whether to write the edit that does it.
    Confirm(Confirm),
    /// Who may sign for what.
    Signers(Board),
    /// Which records of a retired key still count.
    Keep(Box<Keep>),
    /// Whether these are the signers this computer knows.
    Trust(Shown),
    /// What to compare the selected file with.
    Versions(Versions),
    Search(Search),
    History(Box<View>),
    Leave,
    /// Why something that was open closed by itself.
    Closed(String),
}

/// Whether the selected file came up because the one before it was marked.
#[derive(Clone, Copy)]
enum Arrival {
    Chosen,
    /// It did, and is not on the screen yet.
    Unshown,
    /// It did, and is on the screen since then.
    Shown(Instant),
}

/// A reason while it is typed.
struct Asked {
    kind: Kind,
    reason: String,
    about: About,
    /// What a withdrawal takes back.
    audited: Option<Pin>,
}

/// The exact version of a file that something open is about.
#[derive(Clone, PartialEq, Eq)]
struct About {
    version: Exact,
    /// The SHA-256 of what the checkout has instead, while that is not committed. `None` inside when no file
    /// is there.
    edited: Option<Option<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Flow {
    Stay,
    Quit,
    Sign,
    /// Read the repository again.
    Reload,
    /// This control file was edited. Read the repository again, and say so.
    Configured(&'static str),
    /// An edit of a control file was undone or redone, or records were chosen, as the message says. Read the
    /// repository again.
    Undone,
    /// Try out the key in this file, to put it in the place of the one that signs here.
    Rotate(PathBuf),
    /// The signers are trusted from now on. Read the repository again, and say so.
    Trusted,
    /// Open the selected file in an editor, then read the repository again.
    Edit,
}

pub struct App {
    repo: Repo,
    /// The revision under review.
    rev: String,
    title: String,
    /// What to say about the checkout beside the title.
    behind: Option<String>,
    /// Whether this is the review of what is checked out.
    is_checkout: bool,
    /// Paths that the working tree has otherwise than the commit under review. They are shown as they
    /// are there, and cannot be signed.
    uncommitted: BTreeSet<String>,
    report: Report,
    /// What is remembered of the signers outside the repository, once somebody has looked.
    known: Option<Known>,
    nodes: Vec<Node>,
    /// The node of each file, by path.
    files: Rc<BTreeMap<String, usize>>,
    names: Names,
    /// Where every jump was made, the last one last.
    left: Vec<Left>,
    notes: Vec<Note>,
    /// Once somebody has asked for it.
    history: Option<History>,
    selected: usize,
    top: usize,
    marks: BTreeMap<usize, Mark>,
    /// Reasons to withdraw the last audited version. That version may not be the one a mark is for.
    withdrawals: BTreeMap<usize, String>,
    undo: Undo,
    /// By node. They are kept, so going back to a file finds it as it was left.
    previews: BTreeMap<usize, Preview>,
    /// By node too: what was on the screen of each file.
    seen: BTreeMap<usize, Seen>,
    /// Files shown whole although they were audited before.
    whole: BTreeSet<usize>,
    /// What each of these files is compared with, instead of the last audit.
    against: BTreeMap<usize, Version>,
    /// Whether two versions are shown side by side, where there is room.
    split: bool,
    /// Whether function bodies are folded, in every file.
    folded: bool,
    /// Whether the selected file is open, with the keys for it and the screen to itself.
    reading: bool,
    /// Whether the outline of the open file has the keys.
    outlining: bool,
    outline_list: List,
    /// Once the outline scrolled the file, and until that is settled.
    before: Option<Before>,
    /// The other open file, and whether it is the one on the left or on top.
    aside: Option<Aside>,
    aside_first: bool,
    /// What was looked for last.
    searched: String,
    /// Whether the tree has to show the selected row. The wheel may leave it behind.
    follow: bool,
    /// Whether the arrows also stop at what nobody reviews.
    every: bool,
    mode: Mode,
    /// Whether there is something to say about the signers once nothing else is open.
    is_news: bool,
    message: Option<(Color, String)>,
    /// Whether the selected file became another one by itself, so that nobody has seen this one yet.
    unseen: bool,
    arrival: Arrival,
    /// Whether the repository changed since, and could not be read again.
    is_stale: bool,
    /// Where things were drawn last, for the mouse.
    tree_area: Rect,
    preview_area: Rect,
    aside_area: Rect,
    outline_area: Rect,
    buttons: Vec<(Rect, Action)>,
}

impl App {
    pub fn new(repo: Repo, report: Report, base: &str) -> Self {
        let name = repo.root.file_name().unwrap_or_default().to_string_lossy();
        let commit = &report.commit[..report.commit.len().min(9)];
        let title = format!("{name}  {base} @ {commit}");
        let nodes = tree(&report.files);
        let files = nodes.iter().enumerate();
        let files = files.filter(|(_, node)| node.file.is_some());
        let files = files.map(|(index, node)| (node.path.clone(), index));
        let files = Rc::new(files.collect());
        // One that is over is the first thing to know, as it blocks the release.
        let ending = report.endings.iter().max_by_key(|(over, _)| *over);
        let ending =
            ending.map(|(over, text)| (if *over { RED } else { AMBER }, format!("{text}.")));
        let mut app = Self {
            repo,
            rev: base.to_owned(),
            title,
            behind: None,
            is_checkout: false,
            uncommitted: BTreeSet::new(),
            report,
            known: None,
            nodes,
            files,
            names: Names::default(),
            left: Vec::new(),
            notes: Vec::new(),
            history: None,
            selected: 0,
            top: 0,
            marks: BTreeMap::new(),
            withdrawals: BTreeMap::new(),
            undo: Undo::default(),
            previews: BTreeMap::new(),
            seen: BTreeMap::new(),
            whole: BTreeSet::new(),
            against: BTreeMap::new(),
            split: false,
            folded: false,
            reading: false,
            outlining: false,
            outline_list: List::default(),
            before: None,
            aside: None,
            aside_first: false,
            searched: String::new(),
            follow: true,
            every: false,
            mode: Mode::Browse,
            is_news: false,
            message: ending,
            unseen: false,
            arrival: Arrival::Chosen,
            is_stale: false,
            tree_area: Rect::default(),
            preview_area: Rect::default(),
            aside_area: Rect::default(),
            outline_area: Rect::default(),
            buttons: Vec::new(),
        };
        match notes::load(&app.repo) {
            Ok(notes) => app.notes = notes,
            Err(err) => app.message = Some((RED, format!("{err:#}"))),
        }
        app.seek(true, true);
        app
    }

    /// Review what is checked out.
    pub fn on(mut self, checkout: Checkout) -> Self {
        self.behind = match checkout.behind {
            Behind::No => None,
            Behind::By(count, base) => Some(format!("{count} behind {}", visible_line(&base))),
            Behind::Unknown(why) => Some(visible_line(&why)),
        };
        self.uncommitted = checkout.uncommitted;
        self.is_checkout = true;
        self
    }

    /// Whether it came to an open folder after the config last changed.
    fn is_added(&self, file: &File) -> bool {
        let added = self.report.added.as_ref();
        added.is_ok_and(|added| added.paths.contains(&file.entry.path))
    }

    fn is_uncommitted(&self, file: &File) -> bool {
        self.uncommitted.contains(&file.entry.path)
    }

    /// Take over what was open, selected, read and marked in `old`, whose files may be signed or
    /// changed since. Returns the files whose marks no longer fit.
    ///
    /// What was open over the files stays open when all that it is about is the same. Or else it closes and
    /// says why.
    pub fn resume(&mut self, mut old: Self) -> Vec<String> {
        let open = std::mem::replace(&mut old.mode, Mode::Browse);
        let trust_changed = self.keep_trust(&old, matches!(open, Mode::Trust(_)));
        // An audited file is only marked to repair the history, and that may be done by now.
        let audited = |index: usize| {
            let state = &old.report.files[index].state;
            matches!(state, audit::State::Audited { .. })
        };
        let in_steps = old.undo.marked().filter_map(|path| old.file(path));
        if old.marks.keys().copied().chain(in_steps).any(audited) {
            self.history = History::load(&self.repo).ok();
        }
        let place = old.place();
        // The selected row stays where it is on the screen, whatever comes or goes above it.
        let row_of = |app: &Self| app.rows().iter().position(|row| *row == app.selected);
        let above = row_of(&old).and_then(|row| row.checked_sub(old.top));
        (self.folded, self.every, self.split) = (old.folded, old.every, old.split);
        self.searched = std::mem::take(&mut old.searched);
        let mut aside = old.aside.take();
        self.left = std::mem::take(&mut old.left);
        self.keep_names(&mut old);
        let nodes = self.nodes.iter().enumerate();
        let known: BTreeMap<String, usize> = nodes.map(|(i, n)| (n.path.clone(), i)).collect();
        for (from, node) in old.nodes.iter().enumerate() {
            let Some(&to) = known.get(&node.path) else {
                continue;
            };
            self.nodes[to].open = node.open;
            if from == old.selected {
                self.selected = to;
                self.reading = old.reading;
                self.unseen = old.unseen;
                self.arrival = old.arrival;
            }
            // A file is shown as before only when it still is, and is compared with the same.
            let (Some(from_file), Some(to_file)) = (node.file, self.nodes[to].file) else {
                continue;
            };
            let (was, is) = (&old.report.files[from_file], &self.report.files[to_file]);
            let same = old.report.exact(was) == self.report.exact(is)
                // A generated file is described and not shown.
                && (was.tier == Tier::Generated) == (is.tier == Tier::Generated)
                && !old.is_uncommitted(was)
                && !self.is_uncommitted(is);
            // What is signed has another state now, and what it withdrew is no longer audited.
            if same
                && was.state == is.state
                && (!matches!(is.state, audit::State::Audited { .. }) || self.wants_again(is))
                && let Some(mark) = old.marks.remove(&from_file)
            {
                self.marks.insert(to_file, mark);
            }
            if was.audited == is.audited
                && is.tier.reviewed()
                && let Some(reason) = old.withdrawals.remove(&from_file)
            {
                self.withdrawals.insert(to_file, reason);
            }
            if let Some(preview) = old.previews.remove(&from).filter(|_| same) {
                self.previews.insert(to, preview);
                self.show_notes(to);
            }
            if let Some(seen) = old.seen.remove(&from).filter(|_| same) {
                self.seen.insert(to, seen);
            }
            if let Some(version) = old.against.remove(&from) {
                self.against.insert(to, version);
            }
            if old.whole.contains(&from) {
                self.whole.insert(to);
            }
            if let Some(mut other) = aside.take_if(|aside| aside.node == from) {
                if !same {
                    let place = other.preview.text();
                    let place = place.and_then(|text| Some((text.number()?, text.above())));
                    other.preview = self.read_node(to);
                    if let (Some((number, above)), Some(text)) = (place, other.preview.text()) {
                        text.go_to(number, Some(above));
                    }
                }
                other.node = to;
                (self.aside, self.aside_first) = (Some(other), old.aside_first);
            }
        }
        let row = row_of(self).zip(above);
        let top = row.map_or(old.top, |(row, above)| row.saturating_sub(above));
        (self.top, self.follow) = (top, false);
        let same_path = self.nodes[self.selected].path == old.nodes[old.selected].path;
        if same_path && self.previews.contains_key(&self.selected) {
            self.outlining = old.outlining;
            self.before = old.before.take();
            self.outline_list = std::mem::take(&mut old.outline_list);
        }
        // A file that changed is read again, from about where the reader was.
        if !self.previews.contains_key(&self.selected)
            && same_path
            && let Some((number, above)) = place
        {
            self.go_to(number, Some(above));
        }
        self.keep_steps(std::mem::take(&mut old.undo));
        self.keep_open(open, trust_changed);
        if matches!(self.mode, Mode::Browse) && self.is_news {
            self.open_trust();
        }
        // What is left was not taken over.
        let lost = old.marks.keys().chain(old.withdrawals.keys());
        let lost: BTreeSet<&str> = lost.map(|at| &*old.report.files[*at].entry.path).collect();
        lost.into_iter().map(str::to_owned).collect()
    }

    /// Keep `mode`, which was open before this was read, or say why it is closed.
    fn keep_open(&mut self, mut mode: Mode, trust_changed: Option<&'static str>) {
        let why = match &mut mode {
            Mode::Browse => return,
            Mode::Leave if self.marked() == 0 => return,
            Mode::Help(_) | Mode::Version | Mode::Leave | Mode::Closed(_) => None,
            Mode::Reason(asked) => self
                .changed([&asked.about])
                .or_else(|| self.outdated(asked)),
            Mode::Pick(pick) => self.changed(&pick.about),
            Mode::Define(open) => self.changed(&open.about),
            Mode::Note(draft) => self.changed(&draft.about),
            Mode::Tier(choice) => self.outdated_choice(choice),
            Mode::Confirm(confirm) => self.outdated_edit(confirm),
            Mode::Signers(board) => self.changed(&board.about),
            Mode::Keep(open) => self.outdated_keep(open),
            Mode::Trust(_) => trust_changed.map(str::to_owned),
            Mode::Versions(open) => self.changed(&open.about),
            Mode::Search(search) => self.changed(&search.about),
            Mode::History(view) => self.outdated_history(view),
        };
        self.mode = why.map_or(mode, Mode::Closed);
    }

    /// The version of the file at `path` that is shown, if there is one.
    fn about(&self, path: &str) -> Option<About> {
        let file = &self.report.files[self.file(path)?];
        let edited = self.is_uncommitted(file).then(|| {
            let bytes = self.repo.on_disk(path).ok().flatten();
            bytes.map(|bytes| sha256(&bytes))
        });
        Some(About {
            version: self.report.exact(file),
            edited,
        })
    }

    /// The index of the file at `path` in the report.
    fn file(&self, path: &str) -> Option<usize> {
        self.nodes[*self.files.get(path)?].file
    }

    /// What happened to the first of these files that is no longer as it was.
    fn changed<'a>(&self, about: impl IntoIterator<Item = &'a About>) -> Option<String> {
        about.into_iter().find_map(|was| {
            let path = visible_path(&was.version.path);
            let Some(now) = self.about(&was.version.path) else {
                return Some(format!("{path} is gone"));
            };
            if now == *was {
                return None;
            }
            let content = |about: &About| {
                let Exact { mode, blob, .. } = &about.version;
                (mode.clone(), blob.clone(), about.edited.clone())
            };
            let is_same = content(&now) == content(was) && now.version.gone == was.version.gone;
            Some(if is_same && now.version.frozen != was.version.frozen {
                "What still counts of a retired key changed".to_owned()
            } else if is_same && now.version.vouched != was.version.vouched {
                "What a signature of the signers vouches for changed".to_owned()
            } else if now.version.gone && !was.version.gone {
                format!("{path} was removed")
            } else if is_same {
                format!("{path} is compared with something else now")
            } else {
                format!("{path} changed")
            })
        })
    }

    /// Why what is asked about a file, which is the same, makes no sense any more.
    fn outdated(&self, asked: &Asked) -> Option<String> {
        let path = &asked.about.version.path;
        let file = &self.report.files[self.file(path)?];
        let path = visible_path(path);
        if asked.kind == Kind::Withdraw && file.audited != asked.audited {
            return Some(format!("The last audit of {path} is another one now"));
        }
        let problem = self.refusal(asked.kind, file)?.trim_end_matches('.');
        Some(format!("{path} cannot be marked: {problem}"))
    }

    /// Show `fresh` instead, which was read because something changed and not because anybody asked. Returns
    /// the files that lost their marks.
    pub fn update(&mut self, fresh: Self) -> Vec<String> {
        let shown = |app: &Self| {
            let file = app.current().map(|(_, file)| app.report.exact(file));
            (app.nodes[app.selected].path.clone(), file)
        };
        let before = shown(self);
        let mut old = std::mem::replace(self, fresh);
        // What went wrong before is over.
        let message = old.message.take().filter(|_| !old.is_stale);
        let lost = self.resume(old);
        let after = shown(self);
        self.unseen |= before != after;
        let mut news = Vec::new();
        if before.0 != after.0 {
            let gone = visible_path(&before.0);
            news.push(format!("{gone} is gone, so this is another file."));
        }
        if !lost.is_empty() {
            news.push(lost_marks(&lost));
        }
        news.extend(self.undo.said_dropped());
        self.message = if news.is_empty() {
            message.or(self.message.take())
        } else {
            Some((AMBER, news.join(" ")))
        };
        lost
    }

    /// Read everything once more, and take over what still fits. Returns the files that lost their marks.
    fn look_again(&mut self) -> Result<Vec<String>> {
        let root = self.repo.root.clone();
        let rev = (!self.is_checkout).then_some(&*self.rev);
        let (report, checkout) = read(&self.repo, rev)?;
        let mut fresh = Self::new(Repo { root }, report, &self.rev);
        if let Some(checkout) = checkout {
            fresh = fresh.on(checkout);
        }
        if let Some(known) = &self.known {
            fresh = fresh.remembering(known.memory())?;
        }
        Ok(self.update(fresh))
    }

    /// Say why the repository, which changed, could not be read again.
    pub fn keep(&mut self, err: &anyhow::Error) {
        self.is_stale = true;
        self.message = Some((RED, format!("{err:#}")));
    }

    fn rows(&self) -> Vec<usize> {
        let mut rows = Vec::new();
        let mut hidden_below = usize::MAX;
        for (index, node) in self.nodes.iter().enumerate() {
            if node.depth > hidden_below {
                continue;
            }
            hidden_below = if node.file.is_none() && !node.open {
                node.depth
            } else {
                usize::MAX
            };
            rows.push(index);
        }
        rows
    }

    fn select(&mut self, index: usize) {
        self.selected = index;
        self.unseen = false;
        self.arrival = Arrival::Chosen;
        self.follow = true;
        self.outlining = false;
        self.before = None;
    }

    /// Move past the rows nobody has to review, unless `every` one counts.
    fn step(&mut self, by: isize) {
        let mut rows = self.rows();
        rows.retain(|row| self.every || self.nodes[*row].reviewed || *row == self.selected);
        let at = rows
            .iter()
            .position(|row| *row == self.selected)
            .unwrap_or(0);
        let to = at
            .saturating_add_signed(by)
            .min(rows.len().saturating_sub(1));
        if let Some(row) = rows.get(to) {
            self.select(*row);
        }
    }

    /// The next file that still needs a decision. After the last one it goes on from the other end.
    fn next_waiting(&self, forward: bool, include_current: bool) -> Option<usize> {
        let len = self.nodes.len();
        let waiting = |index: &usize| {
            self.nodes[*index].file.is_some_and(|file| {
                let is = &self.report.files[file];
                (is.needs_review() || is.blocks()) && !self.marks.contains_key(&file)
            })
        };
        let first = usize::from(!include_current);
        (first..len + first)
            .map(|by| {
                if forward {
                    (self.selected + by) % len
                } else {
                    (self.selected + len - by % len) % len
                }
            })
            .find(waiting)
    }

    /// Go to the next file that still needs a decision, opening the folders above it.
    fn seek(&mut self, forward: bool, include_current: bool) {
        if let Some(found) = self.next_waiting(forward, include_current) {
            self.reveal(found);
        } else if !include_current {
            self.message = Some((GREEN, self.nothing_left().to_owned()));
        }
    }

    fn nothing_left(&self) -> &'static str {
        match self.marked() {
            0 => "Nothing left to review.",
            _ => "Nothing left to review. Press s to sign what you marked.",
        }
    }

    /// Select a row, and open the folders above it.
    fn reveal(&mut self, node: usize) {
        let mut parent = self.nodes[node].parent;
        while let Some(index) = parent {
            self.nodes[index].open = true;
            parent = self.nodes[index].parent;
        }
        self.select(node);
    }

    fn current(&self) -> Option<(usize, &File)> {
        let file = self.nodes.get(self.selected)?.file?;
        Some((file, &self.report.files[file]))
    }

    fn current_tier(&self) -> Option<Tier> {
        self.current().map(|(_, file)| file.tier)
    }

    /// Whether there is a reason to audit `file` again, although its content may be audited.
    fn wants_again(&self, file: &File) -> bool {
        self.can_vouch(file) || self.repairs(file)
    }

    /// Whether `file` is the list of signers, and signing it can vouch for earlier records.
    fn can_vouch(&self, file: &File) -> bool {
        file.entry.path == SIGNERS && !self.report.vouching.is_empty()
    }

    /// Whether auditing `file` again puts right something in the history.
    fn repairs(&self, file: &File) -> bool {
        let history = self.history.as_ref();
        history.is_some_and(|history| history.wants_again(file))
    }

    /// Why nothing of `kind` can be signed about `file`.
    fn refusal(&self, kind: Kind, file: &File) -> Option<&'static str> {
        let is_withdrawn = matches!(file.state, audit::State::Withdrawn { .. });
        let is_audited = matches!(file.state, audit::State::Audited { .. });
        match file.tier {
            Tier::Open => Some("This file is open, so nobody has to sign it. Press t to lock it."),
            Tier::Undecided => {
                Some("Nobody decided about this file yet. Press t to lock or open it.")
            }
            Tier::Generated => {
                Some("Generated files are not signed. Review the dependencies they pin instead.")
            }
            _ if kind == Kind::Withdraw => file
                .audited
                .is_none()
                .then_some("There is no audit to withdraw here."),
            _ if self.is_uncommitted(file) => {
                Some("Not committed yet, so there is nothing to sign. Commit or undo it.")
            }
            _ if is_audited && (kind != Kind::Audit || !self.wants_again(file)) => {
                Some("This content is already audited.")
            }
            _ if kind == Kind::Waive && file.entry.path == SIGNERS => {
                Some("Signers must be audited, not waived.")
            }
            _ if kind == Kind::Waive && is_withdrawn => {
                Some("This content was withdrawn. Only a new audit covers it again.")
            }
            _ => None,
        }
    }

    /// The selected file, when something of `kind` can be signed about it. Or else a message says why not.
    fn markable(&mut self, kind: Kind) -> Option<usize> {
        let unseen = std::mem::take(&mut self.unseen);
        let problem = match self.current() {
            Some(_) if unseen => CHANGED,
            None if kind == Kind::Withdraw => "Select a file to withdraw its last audit.",
            None => "Select a file. Folders cannot be marked, because their files would go unread.",
            Some((index, file)) => match self.refusal(kind, file) {
                None => return Some(index),
                Some(problem) => problem,
            },
        };
        self.message = Some((AMBER, problem.to_owned()));
        None
    }

    /// The files something will be signed about.
    fn marked(&self) -> usize {
        let both = self.withdrawals.keys();
        self.marks.len() + both.filter(|file| !self.marks.contains_key(file)).count()
    }

    /// Do what `key` means now.
    pub fn key(&mut self, key: KeyEvent) -> Flow {
        let action = self.on_key(key);
        // Whoever types or answers in the status line may not have read what came in beside that.
        if !self.asks_in_status() && !self.is_double(action) {
            self.message = None;
        }
        action.map_or(Flow::Stay, |action| self.act(action))
    }

    /// Do `action`, and go back from a look through the outline that it ended.
    fn act(&mut self, action: Action) -> Flow {
        let flow = self.apply(action);
        self.leave_outline();
        flow
    }

    /// Whether `action` marks the file that came up a moment ago, which nobody can have read yet.
    fn is_double(&self, action: Option<Action>) -> bool {
        action == Some(Action::Audit)
            && matches!(self.mode, Mode::Browse)
            && match self.arrival {
                Arrival::Chosen => false,
                Arrival::Unshown => true,
                Arrival::Shown(since) => since.elapsed() < DOUBLE,
            }
    }

    /// Mark the selected file as audited and go on to the next one to review, or take the mark back and stay.
    fn audit(&mut self) {
        if self.is_double(Some(Action::Audit)) {
            // From the start again, so a key that is held down never gets through.
            self.arrival = Arrival::Unshown;
            if self.message.is_none() {
                let text = "This is the next file. Press a once you have read it.";
                self.message = Some((MUTED, text.to_owned()));
            }
            return;
        }
        let Some(index) = self.markable(Kind::Audit) else {
            return;
        };
        if matches!(self.marks.get(&index), Some(Mark::Audit)) {
            self.say(index, |said| said.mark = None);
            return;
        }
        self.say(index, |said| said.mark = Some(Mark::Audit));
        let mut but = Vec::new();
        if let Some(version) = self.against.get(&self.selected) {
            let label = version.label();
            but.push(format!("you saw what changed since the {label}"));
        }
        let hidden = self.text().map_or(0, |text| text.hidden());
        if hidden > 0 {
            but.push(format!("{hidden} lines are still folded away there"));
        }
        match self.unseen() {
            (0, _) => {}
            (_, 1) => but.push("its only change was never all on the screen".to_owned()),
            (1, all) => but.push(format!(
                "1 of its {all} changes was never all on the screen"
            )),
            (some, all) => but.push(format!(
                "{some} of its {all} changes were never all on the screen"
            )),
        }
        let mut news = Vec::new();
        if !but.is_empty() {
            let path = visible_path(&self.report.files[index].entry.path);
            let but = but.join(", and ");
            news.push(format!("Marked {path} as audited, but {but}."));
        }
        let mut color = if news.is_empty() { GREEN } else { AMBER };
        if let Some(next) = self.next_waiting(true, false) {
            if next < self.selected {
                news.push("Nothing to review below, so this goes on from the top.".to_owned());
                color = AMBER;
            }
            self.reveal(next);
            self.arrival = Arrival::Unshown;
        } else {
            news.push(self.nothing_left().to_owned());
        }
        if !news.is_empty() {
            self.message = Some((color, news.join(" ")));
        }
    }

    /// Remember what is on the screen of the files that are shown.
    fn see(&mut self) {
        if let Some(preview) = self.previews.get_mut(&self.selected) {
            preview.see(self.seen.entry(self.selected).or_default());
        }
        if let Some(aside) = self.aside.as_mut().filter(|_| self.reading) {
            aside.preview.see(self.seen.entry(aside.node).or_default());
        }
    }

    /// How many changes of the selected file were never all on the screen, and how many it has.
    ///
    /// Also while it is shown whole, which says nothing of what was taken out. What the pane shows decides
    /// that and not `whole`, as a pane that was beside this one may show the file the other way.
    fn unseen(&mut self) -> (usize, usize) {
        let (Some(preview), Some(seen)) = (
            self.previews.get(&self.selected),
            self.seen.get(&self.selected),
        ) else {
            return (0, 0);
        };
        let is_gone = self.current().is_some_and(|(_, file)| file.gone);
        if preview.is_compared() || is_gone {
            return preview.unseen(seen);
        }
        self.read_as(self.selected, false).unseen(seen)
    }

    /// Ask why the selected file is waived, or take that back.
    fn waive(&mut self) {
        let Some(index) = self.markable(Kind::Waive) else {
            return;
        };
        if matches!(self.marks.get(&index), Some(Mark::Waive(_))) {
            self.say(index, |said| said.mark = None);
        } else {
            self.ask_why(Kind::Waive, index);
        }
    }

    /// Ask why the last audit of the selected file is withdrawn, or do not withdraw it after all.
    fn withdraw(&mut self) {
        let Some(index) = self.markable(Kind::Withdraw) else {
            return;
        };
        if self.withdrawals.contains_key(&index) {
            self.say(index, |said| said.withdrawal = None);
        } else {
            self.ask_why(Kind::Withdraw, index);
        }
    }

    fn ask_why(&mut self, kind: Kind, index: usize) {
        let file = &self.report.files[index];
        let audited = file.audited.clone();
        if let Some(about) = self.about(&file.entry.path) {
            self.mode = Mode::Reason(Asked {
                kind,
                reason: String::new(),
                about,
                audited,
            });
        }
    }

    /// What `action` does while a reason is typed.
    fn in_reason(&mut self, mut asked: Asked, action: Action) -> Flow {
        match action {
            Action::Close => return Flow::Stay,
            Action::Accept if !asked.reason.trim().is_empty() => {
                if let Some(index) = self.file(&asked.about.version.path) {
                    let reason = asked.reason.trim().to_owned();
                    self.say(index, |said| match asked.kind {
                        Kind::Withdraw => said.withdrawal = Some(reason),
                        _ => said.mark = Some(Mark::Waive(reason)),
                    });
                }
                return Flow::Stay;
            }
            Action::Erase => {
                asked.reason.pop();
            }
            Action::Type(c) => asked.reason.push(c),
            _ => {}
        }
        self.mode = Mode::Reason(asked);
        Flow::Stay
    }

    /// Sign what is marked, or say what is missing for that.
    fn ask_to_sign(&mut self) -> Flow {
        if !self.trusts() {
            self.open_trust();
        } else if self.marked() == 0 {
            self.message = Some((AMBER, "Mark files with `a` first.".to_owned()));
        } else if !self.signers_settled() {
            let text = format!("Mark {SIGNERS} too: until it is signed, no signature counts.");
            self.message = Some((AMBER, text));
        } else {
            return Flow::Sign;
        }
        Flow::Stay
    }

    /// Whether the list of signers is approved, or about to be.
    fn signers_settled(&self) -> bool {
        self.report.signers_base.is_some()
            || self
                .marks
                .keys()
                .any(|index| self.report.files[*index].entry.path == SIGNERS)
    }

    /// Open a file, or open or close a folder.
    fn activate(&mut self) {
        let node = &mut self.nodes[self.selected];
        if node.file.is_some() {
            self.reading = true;
        } else {
            node.open = !node.open;
            self.follow = true;
        }
    }

    /// Whether there is something to compare the selected file with.
    fn is_compared(&self) -> bool {
        self.current().is_some_and(|(_, file)| {
            let is_against = self.against.contains_key(&self.selected);
            (is_against || compared(file, self.is_uncommitted(file)).is_some()) && !file.gone
        })
    }

    /// Change between the whole file and what changed in it.
    fn toggle_whole(&mut self) {
        if !self.is_compared() {
            let text = "There is no earlier audit to compare this with.".to_owned();
            self.message = Some((AMBER, text));
            return;
        }
        if !self.whole.remove(&self.selected) {
            self.whole.insert(self.selected);
        }
        let place = self.place();
        self.previews.remove(&self.selected);
        if let Some((number, above)) = place {
            self.go_to(number, Some(above));
        }
    }

    /// Change between two versions side by side and one below the other.
    fn toggle_split(&mut self) {
        self.split = !self.split;
        let is_compared = self.previews.get(&self.selected);
        let is_compared = is_compared.is_some_and(Preview::is_compared);
        let text = if !self.split {
            "Old and new lines are in one column."
        } else if !is_compared {
            "Files that are compared with another version have it beside them now."
        } else if self.preview_area.width < ROOM {
            "There is no room for two versions here. Open the file, or make the window wider."
        } else {
            "The other version is on the left."
        };
        self.message = Some((MUTED, text.to_owned()));
    }

    /// Fold the function bodies of every file, or open them.
    fn toggle_folds(&mut self) {
        self.folded = !self.folded;
        let aside = self.aside.iter_mut().map(|aside| &mut aside.preview);
        let previews = self.previews.values_mut().chain(aside);
        let texts = previews.filter_map(Preview::text);
        texts.for_each(|text| text.fold(self.folded));
        let text = if self.folded {
            "Function bodies are folded, in every file. z opens them."
        } else {
            "Function bodies are open."
        };
        self.message = Some((MUTED, text.to_owned()));
    }

    fn page(&self) -> isize {
        self.previews.get(&self.selected).map_or(1, Preview::page)
    }

    fn scroll(&mut self, by: isize) {
        if let Some(text) = self.text() {
            text.scroll(by);
        }
    }

    fn move_by(&mut self, by: isize) {
        if let Some(text) = self.text() {
            text.step(by);
        }
    }

    /// The lines of the selected file, once it has been drawn.
    fn text(&mut self) -> Option<&mut Text> {
        self.previews.get_mut(&self.selected)?.text()
    }

    /// The line the reader is at in the selected file, and how many rows are shown above it.
    fn place(&mut self) -> Option<(usize, usize)> {
        let text = self.text()?;
        Some((text.number()?, text.above()))
    }

    /// Go to a line of the selected file, with `above` rows over it.
    fn go_to(&mut self, number: usize, above: Option<usize>) {
        self.load();
        if let Some(text) = self.text() {
            text.go_to(number, above);
        }
    }

    /// Do what a click or a turn of the wheel means where it was made.
    pub fn mouse(&mut self, mouse: MouseEvent) -> Flow {
        let by = match mouse.kind {
            MouseEventKind::ScrollUp => -WHEEL,
            MouseEventKind::ScrollDown => WHEEL,
            MouseEventKind::Down(MouseButton::Left | MouseButton::Right) => 0,
            _ => return Flow::Stay,
        };
        let at = Position::new(mouse.column, mouse.row);
        let action = match mouse.kind {
            MouseEventKind::Down(MouseButton::Right) => self.on_right_click(at),
            _ => self.on_mouse(at, by),
        };
        if by == 0 && !self.asks_in_status() && !self.is_double(action) {
            self.message = None;
        }
        action.map_or(Flow::Stay, |action| self.act(action))
    }

    /// One audit, plus one waiver and one withdrawal for each distinct reason.
    ///
    /// Withdrawals are last, so nothing signed along with one covers what it takes back.
    pub fn bodies(&self) -> Vec<Body> {
        let mut audited = Vec::new();
        let mut waived: BTreeMap<&str, Vec<&File>> = BTreeMap::new();
        let mut withdrawn: BTreeMap<&str, Vec<&File>> = BTreeMap::new();
        for (index, mark) in &self.marks {
            let file = &self.report.files[*index];
            match mark {
                Mark::Audit => audited.push(file),
                Mark::Waive(reason) => waived.entry(reason).or_default().push(file),
            }
        }
        for (index, reason) in &self.withdrawals {
            let file = &self.report.files[*index];
            withdrawn.entry(reason).or_default().push(file);
        }
        let mut bodies: Vec<Body> = Vec::new();
        if !audited.is_empty() {
            bodies.push(self.report.body(Kind::Audit, None, &audited));
        }
        for (kind, reasons) in [(Kind::Waive, waived), (Kind::Withdraw, withdrawn)] {
            for (reason, files) in reasons {
                let reason = Some(reason.to_owned());
                let last = bodies.last().map(|body| body.created);
                bodies.push(self.report.body(kind, reason, &files).after(last));
            }
        }
        bodies
    }

    /// Sign everything that is marked with the key in the file `key`. Returns how many files that were.
    ///
    /// Everything is read once more before that. When a mark no longer fits, it is dropped and nothing is
    /// signed.
    pub fn sign(&mut self, key: &Path) -> Result<usize> {
        let fingerprint = Key::read(key)?.fingerprint().to_owned();
        let untrusted = "nobody here trusts the signers of this repository, so nothing was signed";
        if !self.trusts() {
            bail!(untrusted);
        }
        let lost = self.look_again().context("nothing was signed")?;
        let signed = if !lost.is_empty() {
            Err(anyhow!("{} Nothing was signed.", lost_marks(&lost)))
        } else if !self.trusts() {
            Err(anyhow!(untrusted))
        } else {
            self.sign_marked(key, &fingerprint)
        };
        // Steps may be gone without any mark being lost.
        signed.map_err(|err| match self.undo.said_dropped() {
            Some(steps) => {
                let err = format!("{err:#}");
                anyhow!("{}. {steps}", err.trim_end_matches('.'))
            }
            None => err,
        })
    }

    /// Sign what is marked, as it was read last. Returns how many files that were.
    fn sign_marked(&mut self, key: &Path, fingerprint: &str) -> Result<usize> {
        let bodies = self.bodies();
        self.may_sign(fingerprint, &bodies)?;
        let vouched = self.report.vouched_by(&Key::read(key)?);
        let signers = self.report.files.iter().enumerate();
        let mut signers = signers.filter(|(at, file)| {
            file.entry.path == SIGNERS && self.marks.contains_key(at) && !self.repairs(file)
        });
        let is_only_to_vouch =
            signers.any(|(_, file)| matches!(file.state, audit::State::Audited { .. }));
        if is_only_to_vouch && vouched.is_empty() {
            bail!(
                "{SIGNERS} is audited already, and {fingerprint} can vouch for nothing in it: that takes a \
                 kind of key that lasts longer. Nothing was signed"
            );
        }
        // What this key signed just now.
        let mut signed = Vec::new();
        for mut body in apart(bodies, fingerprint) {
            let own = body.frozen.iter_mut().find(|f| f.key == fingerprint);
            if let Some(own) = own {
                own.records.append(&mut signed);
            }
            if body.is_about_signers() {
                body = body.vouching(vouched.clone());
            }
            record::sign(&self.repo, key, &body, |key| {
                self.report.signers.is_active(key)
            })?;
            self.remember_signed(&body)?;
            signed.push(body.digest()?);
        }
        Ok(self.marked())
    }

    /// An error when `key` may not sign for something in `bodies`. Such a record would not count.
    pub fn may_sign(&self, key: &str, bodies: &[Body]) -> Result<()> {
        let signers = &self.report.signers;
        if signers.is_retired(key) {
            bail!("{key} is retired, so it signs nothing new");
        }
        let Some(name) = signers.name(key) else {
            bail!("{key} is not in {SIGNERS}");
        };
        let is_about_signers = |body: &Body| body.files.iter().all(|pin| pin.path == SIGNERS);
        let may = |body: &Body| {
            body.kind == Kind::Withdraw || body.removed.is_empty() && is_about_signers(body)
        };
        if let Some(last) = signers.until(key).filter(|last| *last < today())
            && !bodies.iter().all(may)
        {
            bail!(
                "the last day of {key} was {last}. Now it only withdraws, or changes {SIGNERS} alone"
            );
        }
        for body in bodies {
            let removed = body.removed.iter().map(|removal| &removal.path);
            for path in body.files.iter().map(|pin| &pin.path).chain(removed) {
                let file = self.report.files.iter();
                let file = file.clone().find(|file| file.entry.path == *path);
                let area = file.and_then(|file| file.area.as_deref());
                if !signers.reaches(key, path, area) {
                    bail!(
                        "{} may not sign for {}, only {}. Nothing was signed",
                        visible_line(name),
                        visible_path(path),
                        visible_line(&signers.who(path, area).join(", "))
                    );
                }
            }
        }
        Ok(())
    }

    pub fn draw(&mut self, frame: &mut Frame) {
        let mut status = wrap(&self.status(), 1, frame.area().width);
        // The header and the keys take a row each. Rows of text start with a space, so none of them
        // can pass for the `…`.
        cut(&mut status, frame.area().height.saturating_sub(2).min(4));
        let [header, body, about, keys] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(status.len() as u16),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        self.buttons.clear();
        self.draw_header(frame, header);
        if matches!(self.mode, Mode::History(_)) {
            self.draw_history(frame, body);
        } else if self.reading {
            self.tree_area = Rect::default();
            self.aside_area = Rect::default();
            let mine = self.draw_aside(frame, body);
            let left = self.draw_outline(frame, mine);
            self.draw_preview(frame, left);
        } else {
            let [left, right] =
                Layout::horizontal([Constraint::Percentage(38), Constraint::Fill(1)]).areas(body);
            self.aside_area = Rect::default();
            self.draw_tree(frame, left);
            let left = self.draw_outline(frame, right);
            self.draw_preview(frame, left);
        }
        frame.render_widget(Paragraph::new(status), about);
        self.draw_keys(frame, keys);
        match &self.mode {
            Mode::Help(_) => self.draw_help(frame),
            Mode::Version => draw_version(frame),
            Mode::Reason(asked) => draw_reason(frame, asked.kind, &asked.reason),
            Mode::Closed(why) => draw_closed(frame, why),
            Mode::Pick(_) => self.draw_pick(frame),
            Mode::Define(_) => self.draw_definition(frame),
            Mode::Note(draft) => Self::draw_note(frame, draft),
            Mode::Tier(_) => self.draw_tiers(frame),
            Mode::Confirm(_) => self.draw_confirm(frame),
            Mode::Signers(_) => self.draw_signers(frame),
            Mode::Keep(_) => self.draw_keep(frame),
            Mode::Trust(_) => self.draw_trust(frame),
            Mode::Versions(_) => self.draw_versions(frame),
            Mode::Browse | Mode::History(_) | Mode::Search(_) | Mode::Leave => {}
        }
        // A box may cover some of it.
        if matches!(self.mode, Mode::Browse | Mode::Search(_) | Mode::Leave) {
            self.see();
        }
        if matches!(self.arrival, Arrival::Unshown) {
            self.arrival = Arrival::Shown(Instant::now());
        }
    }

    fn draw_help(&mut self, frame: &mut Frame) {
        let keys = if self.reading { READING } else { KEYS };
        let Mode::Help(top) = &mut self.mode else {
            return;
        };
        let wide = frame.area().width >= 104;
        let columns = if wide {
            vec![help(keys), help(MEANINGS)]
        } else {
            vec![[help(keys), vec![Line::default()], help(MEANINGS)].concat()]
        };
        let rows = columns.iter().map(Vec::len).max().unwrap_or(0) as u16;
        let area = frame.area().centered(
            Constraint::Length(if wide { 104 } else { 54 }),
            Constraint::Length(rows + 2),
        );
        *top = (*top).min(rows.saturating_sub(area.height.saturating_sub(2)));
        let title = if rows + 2 > area.height {
            " help, ↑ ↓ for more "
        } else {
            " help "
        };
        frame.render_widget(Clear, area);
        let block = pane(title.to_owned(), ACCENT);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let areas = Layout::horizontal(columns.iter().map(|_| Constraint::Fill(1)));
        for (column, area) in columns.into_iter().zip(areas.split(inner).iter()) {
            frame.render_widget(Paragraph::new(column).scroll((*top, 0)), *area);
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let locked = || {
            self.report
                .files
                .iter()
                .filter(|file| file.tier == Tier::Locked)
        };
        let waiting = locked().filter(|file| file.needs_review()).count();
        let waived = locked()
            .filter(|file| matches!(file.state, audit::State::Waived { .. }))
            .count();
        let alarm = self.known.as_ref().and_then(|known| known.trust.alarm());
        let alarm = alarm.map_or(String::new(), |alarm| format!(" ⚠ {alarm} "));
        let dark = Color::Rgb(17, 17, 27);
        let mut spans = vec![
            " countersign ".bold().fg(dark).bg(ACCENT),
            alarm.bold().fg(dark).bg(RED),
            format!("  {}  ", self.title).fg(MUTED),
            format!("✓ {} audited  ", locked().count() - waiting - waived).fg(GREEN),
        ];
        if waived > 0 {
            spans.push(format!("~ {waived} waived  ").fg(PEACH));
        }
        spans.push(match waiting {
            0 => "nothing to review".fg(GREEN),
            _ => format!("● {waiting} to review").fg(AMBER),
        });
        let undecided = self.report.files.iter();
        let undecided = undecided.filter(|file| file.tier == Tier::Undecided);
        match undecided.count() {
            0 => {}
            count => spans.push(format!("  ? {count} undecided").fg(RED)),
        }
        if let Ok(added) = &self.report.added
            && !added.paths.is_empty()
        {
            spans.push(format!("  + {} new, open", added.paths.len()).fg(PEACH));
        }
        if !self.uncommitted.is_empty() {
            let count = self.uncommitted.len();
            spans.push(format!("  ✎ {count} not committed").fg(AMBER));
        }
        if self.is_stale {
            spans.push("  ! not up to date".fg(RED));
        }
        if let Some(behind) = &self.behind {
            spans.push(format!("  ↓ {behind}").fg(AMBER));
        }
        frame.render_widget(Line::from(spans), area);
    }

    fn draw_tree(&mut self, frame: &mut Frame, area: Rect) {
        let block = pane(" files ".to_owned(), ACCENT);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let rows = self.rows();
        let at = rows
            .iter()
            .position(|row| *row == self.selected)
            .unwrap_or(0);
        // Without a row to draw in, the list still scrolls as if it had one.
        let height = usize::from(inner.height).max(1);
        self.tree_area = inner;
        if self.follow {
            self.top = self.top.clamp((at + 1).saturating_sub(height), at);
        }
        self.top = self.top.min(rows.len().saturating_sub(height));
        for (area, index) in inner.rows().zip(rows.iter().skip(self.top)) {
            let (left, right) = self.row(*index);
            let right = right.right_aligned();
            let [name, count] = Layout::horizontal([
                Constraint::Fill(1),
                Constraint::Length(right.width() as u16 + 1),
            ])
            .areas(area);
            // The preview has all of a name that is cut.
            frame.render_widget(cut_to(left, name.width), name);
            frame.render_widget(right, count);
            if *index == self.selected {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(area, style);
            }
        }
    }

    fn row(&self, index: usize) -> (Line<'_>, Line<'_>) {
        let node = &self.nodes[index];
        let indent = Span::raw("  ".repeat(node.depth));
        let Some(file) = node.file else {
            let color = if node.locked > 0 { ACCENT } else { MUTED };
            let chevron = chevron(node.open, IconStyle::Unicode);
            let name = format!(" {chevron} {}", visible_path(&node.name));
            let done = node.locked - node.waiting;
            let count = match (node.locked, node.waiting) {
                (0, _) => Span::raw(""),
                (all, 0) => format!("{done}/{all}").fg(GREEN),
                (all, _) => format!("{done}/{all}").fg(AMBER),
            };
            return (Line::from(vec![indent, name.fg(color)]), count.into());
        };
        let file_state = &self.report.files[file];
        let (glyph, color) = match (&file_state.state, file_state.tier) {
            (_, Tier::Generated) => ("≡", MUTED),
            (_, Tier::Undecided) => ("?", RED),
            (audit::State::Unreviewed, _) if self.is_added(file_state) => ("+", PEACH),
            (audit::State::Unreviewed, _) => ("·", MUTED),
            (audit::State::Audited { .. }, _) if file_state.newer.is_some() => ("↶", PEACH),
            (audit::State::Audited { .. }, _) => ("✓", GREEN),
            (audit::State::Waived { .. }, _) => ("~", PEACH),
            (_, Tier::Warn) => ("!", PEACH),
            _ if file_state.gone => ("✗", RED),
            (audit::State::Withdrawn { .. }, _) => ("⊘", RED),
            (audit::State::Changed { .. }, _) => ("●", AMBER),
            (audit::State::New, _) => ("◆", ACCENT),
        };
        let name = Span::raw(format!(" {}", visible_path(&node.name)));
        let name = if !file_state.tier.reviewed() && !file_state.blocks() {
            name.fg(MUTED)
        } else if file_state.gone {
            name.crossed_out()
        } else {
            name
        };
        let mark = match self.marks.get(&file) {
            Some(Mark::Audit) => "marked".fg(GREEN),
            Some(Mark::Waive(_)) => "waive".fg(PEACH),
            None => Span::raw(""),
        };
        let withdraw = match (self.withdrawals.get(&file), &mark) {
            (None, _) => "",
            (Some(_), mark) if mark.content.is_empty() => "withdraw",
            (Some(_), _) => "withdraw + ",
        };
        let edited = if self.is_uncommitted(file_state) {
            "✎ "
        } else {
            ""
        };
        (
            Line::from(vec![indent, " ".into(), glyph.fg(color), name]),
            Line::from(vec![edited.fg(AMBER), withdraw.fg(RED), mark]),
        )
    }

    /// Read the selected file, unless it has been read.
    fn load(&mut self) {
        if !self.previews.contains_key(&self.selected) {
            let preview = self.read_node(self.selected);
            self.previews.insert(self.selected, preview);
            self.show_notes(self.selected);
        }
    }

    /// What to show for a row of the tree.
    fn read_node(&self, index: usize) -> Preview {
        self.read_as(index, self.whole.contains(&index))
    }

    /// The same, as the `whole` file or as what changed in it.
    fn read_as(&self, index: usize, whole: bool) -> Preview {
        let node = &self.nodes[index];
        let Some(file) = node.file.map(|file| &self.report.files[file]) else {
            let note = match (node.locked, node.waiting) {
                (0, _) => "Nobody has to read anything in this folder.".to_owned(),
                (all, 0) => format!("All {all} files to read are settled."),
                (all, waiting) => format!("{waiting} of {all} files need review."),
            };
            return Preview::note(visible_path(&node.path), note);
        };
        let path = &file.entry.path;
        if file.tier == Tier::Generated {
            return Preview::note(visible_path(path), GENERATED);
        }
        let against = self.against.get(&index);
        let mut preview =
            Preview::load(&self.repo, file, whole, self.is_uncommitted(file), against);
        if path == CONFIG
            && file.needs_review()
            && let Ok(Some(new)) = self.repo.on_disk(CONFIG)
        {
            let old = file.base().and_then(|base| self.repo.blob(base).ok());
            let paths = self.report.paths().map(|(path, _)| path);
            preview.say_first(config_effects(old.as_deref(), &new, paths));
        }
        if path == SIGNERS {
            let mut rows = self.report.frozen_rows();
            rows.extend(self.report.vouching_rows());
            if file.needs_review()
                && let Ok(Some(new)) = self.repo.on_disk(SIGNERS)
            {
                let old = self.report.signers_base.as_ref();
                let old = old.and_then(|base| base.content(&self.repo).ok());
                rows.splice(0..0, signer_effects(old.as_deref(), &new));
            }
            preview.say_first(rows);
        }
        if let Some(text) = preview.text().filter(|_| self.folded) {
            text.fold(true);
        }
        preview
    }

    fn draw_preview(&mut self, frame: &mut Frame, area: Rect) {
        self.load();
        if let Some(preview) = self.previews.get_mut(&self.selected) {
            let (text, places) = draw_open(frame, area, preview, self.reading, self.split);
            self.preview_area = text;
            self.buttons.extend(places);
        }
    }

    /// Whether what is open is in the status line, where a message has to share the room.
    fn asks_in_status(&self) -> bool {
        matches!(self.mode, Mode::Search(_) | Mode::Leave)
    }

    /// What there is to say about the selected file, or about the last key.
    fn status(&self) -> Line<'static> {
        let asked = match &self.mode {
            Mode::Search(search) => {
                let typed = visible_line(&search.typed);
                Some(if search.is_found {
                    format!(" /{typed}").fg(ACCENT)
                } else {
                    format!(" /{typed}  is not here").fg(RED)
                })
            }
            Mode::Leave => Some(" Quit without signing what you marked? y to quit".fg(AMBER)),
            _ => None,
        };
        if let Some(asked) = asked {
            let mut line = Line::from(asked);
            if let Some((color, message)) = &self.message {
                line.push_span(format!("  {message}").fg(*color));
            }
            return line;
        }
        if let Some((color, message)) = &self.message {
            return format!(" {message}").fg(*color).into();
        }
        if matches!(self.mode, Mode::History(_)) {
            return self.history_status();
        }
        if self
            .current()
            .is_some_and(|(_, file)| self.is_uncommitted(file) && !file.gone)
        {
            return " shown as in the checkout, not committed yet"
                .fg(AMBER)
                .into();
        }
        match self.current().and_then(|(index, _)| self.marks.get(&index)) {
            Some(Mark::Audit) => return " marked as audited, not signed yet".fg(GREEN).into(),
            Some(Mark::Waive(reason)) => {
                let reason = visible_line(reason);
                let text = format!(" marked as waived, not signed yet: {reason}");
                return text.fg(PEACH).into();
            }
            None => {}
        }
        let who = |by: &str, on: &str| format!("by {} on {on}", visible_line(by));
        let why =
            |by: &str, on: &str, reason: &str| format!("{}: {}", who(by, on), visible_line(reason));
        let about = match self.current().map(|(_, file)| (&file.state, file.gone)) {
            Some((audit::State::Changed { on, .. }, true)) => {
                format!("removed since the audit of {on}")
            }
            Some((audit::State::New, true)) => "removed, no audit of it counts".to_owned(),
            Some((audit::State::Waived { by, on, reason }, true)) => {
                format!("removal waived {}", why(by, on, reason))
            }
            Some((audit::State::Audited { by, on }, _)) => {
                let newer = self.current().and_then(|(_, file)| file.newer.as_ref());
                let but = newer.map_or(String::new(), |newer| {
                    format!(", but another version was on {newer}")
                });
                format!("audited {}{but}", who(by, on))
            }
            Some((audit::State::Waived { by, on, reason }, false)) => {
                format!("waived {}", why(by, on, reason))
            }
            Some((audit::State::Changed { on, .. }, false)) => {
                format!("changed since the audit of {on}")
            }
            Some((audit::State::Withdrawn { by, on, reason, .. }, _)) => {
                format!("withdrawn {}", why(by, on, reason))
            }
            Some((audit::State::New, false)) => "never audited".to_owned(),
            Some((audit::State::Unreviewed, _)) if self.current_tier() == Some(Tier::Generated) => {
                "not signed here".to_owned()
            }
            Some((audit::State::Unreviewed, _)) if self.current_tier() == Some(Tier::Undecided) => {
                "press t to lock or open it".to_owned()
            }
            Some((audit::State::Unreviewed, _)) => {
                let new = self.current().is_some_and(|(_, file)| self.is_added(file));
                let new = if new {
                    ", new since the config changed"
                } else {
                    ""
                };
                format!("nobody has to read it{new}")
            }
            None => return Line::default(),
        };
        let decided = self.current().map(|(_, file)| {
            let area = file.area.as_ref();
            let area = area.map_or(String::new(), |area| {
                format!(" in area {}", visible_line(area))
            });
            format!("{}{area}", file.decided)
        });
        format!(" {about}, {}", decided.unwrap_or_default())
            .fg(MUTED)
            .into()
    }

    /// The keys that do something now. They can be clicked too.
    fn draw_keys(&mut self, frame: &mut Frame, area: Rect) {
        match &self.mode {
            Mode::Signers(board) if !board.asks() => {
                let choose = match self.report.retiring.is_empty() {
                    true => "",
                    false => " c what counts,",
                };
                let keys = " a add, l limit, u last day, r retire, d drop, R rotate yours, t trust, esc to leave";
                let keys = format!("{choose}{keys}").fg(MUTED);
                frame.render_widget(cut_to(keys.into(), area.width), area);
                return;
            }
            Mode::Keep(open) if !open.asks() => {
                let keys = " space this one, a all or none, c those in a commit, enter to choose, esc to cancel";
                frame.render_widget(cut_to(keys.fg(MUTED).into(), area.width), area);
                return;
            }
            Mode::Reason(_) | Mode::Note(_) | Mode::Signers(_) | Mode::Keep(_) => {
                frame.render_widget(" enter to confirm, esc to cancel".fg(MUTED), area);
                return;
            }
            Mode::Trust(_) => {
                let keys = self.trust_keys().fg(MUTED);
                frame.render_widget(cut_to(keys.into(), area.width), area);
                return;
            }
            Mode::Pick(_) => {
                frame.render_widget(" enter to go there, esc to stay".fg(MUTED), area);
                return;
            }
            Mode::Define(_) => {
                let keys = " tab next name, enter to go there, backspace to the last one, ↑ ↓ to read, esc to leave";
                frame.render_widget(cut_to(keys.fg(MUTED).into(), area.width), area);
                return;
            }
            Mode::Search(_) => {
                let keys =
                    " type to search, ↓ next, ↑ previous, enter to stay there, esc to go back";
                frame.render_widget(cut_to(keys.fg(MUTED).into(), area.width), area);
                return;
            }
            Mode::Versions(_) => {
                frame.render_widget(" enter to compare, esc to cancel".fg(MUTED), area);
                return;
            }
            Mode::Tier(_) => {
                frame.render_widget(" enter to choose, esc to cancel".fg(MUTED), area);
                return;
            }
            Mode::Confirm(_) => {
                frame.render_widget(" y to write it, esc to cancel".fg(MUTED), area);
                return;
            }
            Mode::History(view) => {
                let keys = if view.is_difference() {
                    " ↑ ↓ to read, c next change, esc back to the history"
                } else {
                    " enter to compare with now, v to start from this version, n next problem, tab all \
                     or this path, esc to leave"
                };
                frame.render_widget(cut_to(keys.fg(MUTED).into(), area.width), area);
                return;
            }
            Mode::Closed(_) => {
                frame.render_widget(" esc to go on".fg(MUTED), area);
                return;
            }
            Mode::Leave => return,
            Mode::Browse | Mode::Help(_) | Mode::Version => {}
        }
        let outline = self.previews.get(&self.selected);
        let outline = outline.is_some_and(|preview| !preview.outline.is_empty());
        let chosen = self.text().is_some_and(|text| text.picked().is_some());
        let jumped = !self.left.is_empty();
        let folds = self.text().is_some_and(|text| text.has_folds());
        let mark = self.current().and_then(|(index, _)| self.marks.get(&index));
        let mut spans = Vec::new();
        let mut buttons = Vec::new();
        let mut x = area.x;
        let mut button = |action: Action, key: &str, does: &str, color: Color| {
            let (key, does) = (format!(" {key} "), format!("{does} "));
            let width = (key.chars().count() + does.chars().count()) as u16;
            let place = Rect::new(x, area.y, width, 1).intersection(area);
            buttons.push((place, action));
            x = x.saturating_add(width);
            spans.push(key.fg(ACCENT));
            spans.push(does.fg(color));
        };
        let file = self.current().map(|(_, file)| file);
        let reviewed = file.is_some_and(|file| file.tier.reviewed());
        if self.reading && self.outlining {
            button(Action::Close, "esc", "go back", MUTED);
            button(Action::Accept, "enter", "stay there", MUTED);
            button(Action::Define, "p", "peek", MUTED);
            button(Action::Uses, "u", "uses", MUTED);
        } else if self.reading {
            button(Action::Close, "esc", "files", MUTED);
            button(Action::Edit, "e", "edit", MUTED);
            if chosen {
                button(Action::Follow, "enter", "definition", MUTED);
                button(Action::Define, "p", "peek", MUTED);
                button(Action::Uses, "u", "uses", MUTED);
            }
            if jumped {
                button(Action::Back, "ctrl-o", "back", MUTED);
            }
        } else {
            button(Action::Open, "enter", "open", MUTED);
        }
        let again = file.is_some_and(|file| self.wants_again(file));
        if again && !file.is_some_and(File::needs_review) {
            let does = if mark.is_some() {
                "unmark"
            } else {
                "audit again"
            };
            button(Action::Audit, "a", does, MUTED);
        }
        if file.is_some_and(File::needs_review) {
            let (audit, waive) = match mark {
                Some(Mark::Audit) => ("unmark", "waive"),
                Some(Mark::Waive(_)) => ("audited", "unmark"),
                None => ("audited", "waive"),
            };
            button(Action::Audit, "a", audit, MUTED);
            button(Action::Waive, "w", waive, MUTED);
        }
        if reviewed && file.is_some_and(|file| file.audited.is_some()) {
            button(Action::Withdraw, "x", "withdraw", MUTED);
        }
        if self.is_compared() {
            let whole = self.whole.contains(&self.selected);
            let does = if whole { "changes" } else { "plain" };
            button(Action::Whole, "f", does, MUTED);
            if !whole {
                button(Action::Change { forward: true }, "c", "change", MUTED);
            }
        }
        if self.reading && folds {
            let does = if self.folded { "unfold" } else { "fold" };
            button(Action::Fold, "z", does, MUTED);
        }
        if self.reading {
            button(Action::Note, "m", "note", MUTED);
        }
        if self.reading && outline && !self.outlining {
            button(Action::Outline, "o", "outline", MUTED);
        }
        button(Action::Seek { forward: true }, "n", "next", MUTED);
        button(Action::Help, "?", "help", MUTED);
        if self.marked() > 0 {
            let does = format!("sign {} marked", self.marked());
            button(Action::Sign, "s", &does, GREEN);
        }
        // Last, because it is the one to miss least on a narrow screen.
        button(Action::Tier { all: false }, "t", "tier", MUTED);
        button(Action::History, "H", "history", MUTED);
        if self.undo.can_undo() {
            button(Action::Undo, "ctrl-z", "undo", MUTED);
        }
        if self.undo.can_redo() {
            button(Action::Redo, "ctrl-y", "redo", MUTED);
        }
        self.buttons.append(&mut buttons);
        frame.render_widget(Line::from(spans), area);
    }
}

/// Draw a file in a frame, and return where its lines are and what a click on the frame does.
fn draw_open(
    frame: &mut Frame,
    area: Rect,
    preview: &mut Preview,
    reading: bool,
    split: bool,
) -> (Rect, Vec<(Rect, Action)>) {
    let color = if reading { ACCENT } else { MUTED };
    let rows = title_rows(&preview.title, area);
    let title = if rows.is_empty() {
        format!(" {} ", preview.title)
    } else {
        String::new()
    };
    let block = pane(title, color);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [head, rule, body] = Layout::vertical([
        Constraint::Length(rows.len() as u16),
        Constraint::Length(u16::from(!rows.is_empty())),
        Constraint::Fill(1),
    ])
    .areas(inner);
    let is_titled = rows.is_empty();
    frame.render_widget(Paragraph::new(rows), head);
    frame.render_widget("─".repeat(rule.width.into()).fg(MUTED), rule);
    preview.split(split && body.width >= ROOM);
    preview.render(body, frame.buffer_mut(), reading);
    if let Some(head) = preview.goes_on() {
        let titled = if is_titled {
            Line::raw(&preview.title).width() as u16 + 4
        } else {
            1
        };
        let place = Rect {
            x: area.x + titled.min(area.width),
            width: area.width.saturating_sub(titled + 2),
            height: 1,
            ..area
        };
        // Too little of it says nothing.
        if place.width >= 20 {
            let head = Line::from(vec!["↑ ".fg(color), format!("{head} ").fg(AMBER)]);
            frame.render_widget(cut_to(head, place.width), place.intersection(area));
        }
    }
    let mut places = Vec::new();
    let Some(text) = preview.text_ref() else {
        return (body, places);
    };
    // What is left of the frame below, between its corners.
    let mut room = Rect {
        x: area.x + 2.min(area.width),
        y: area.bottom().saturating_sub(1),
        width: area.width.saturating_sub(4),
        height: 1,
    }
    .intersection(area);
    if let Some((top, height, all)) = text.position() {
        let last = all - height;
        let hidden = text.hidden();
        let seen = match hidden {
            0 => format!(" {}% ", (top + height) * 100 / all),
            _ => format!(" {}%, {hidden} folded ", (top + height) * 100 / all),
        };
        let end = Rect {
            x: area.right().saturating_sub(seen.len() as u16 + 2),
            y: area.bottom().saturating_sub(1),
            width: seen.len() as u16,
            height: 1,
        };
        room.width = room.width.saturating_sub(end.width + 1);
        frame.render_widget(seen.fg(color), end.intersection(area));
        let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .track_symbol(Some("│"))
            .track_style(Style::new().fg(color))
            .thumb_symbol("┃")
            .thumb_style(Style::new().fg(ACCENT));
        let edge = Rect {
            width: body.width + 1,
            ..body
        };
        let mut state = ScrollbarState::new(last + 1)
            .position(top)
            .viewport_content_length(height);
        frame.render_stateful_widget(bar, edge, &mut state);
        let cells = edge.rows().zip(text.bar(edge.height));
        for (row, (line, change)) in cells {
            let cell = Rect {
                x: body.right(),
                width: 1,
                ..row
            }
            .intersection(area);
            places.push((cell, Action::Line(line)));
            let Some(change) = change else {
                continue;
            };
            let color = match change {
                Change::Added => GREEN,
                Change::Removed => RED,
                Change::Both => AMBER,
            };
            if let Some(cell) = frame.buffer_mut().cell_mut(cell.as_position()) {
                // Wider than the line beside it, and wider still where that is what is on the screen.
                let shown = cell.symbol() == "┃";
                cell.set_symbol(if shown { "█" } else { "▐" }).set_fg(color);
            }
        }
    }
    if let Some(around) = text.around() {
        places.extend(draw_changes(frame, room, &around, color));
    }
    (body, places)
}

/// Say in `area` which change the reader is at and how many are off the screen, and return where a click goes
/// to those.
fn draw_changes(
    frame: &mut Frame,
    area: Rect,
    around: &Around,
    color: Color,
) -> Vec<(Rect, Action)> {
    let Around {
        all, at, inside, ..
    } = *around;
    let here = match at {
        0 => format!(" before change 1 of {all} "),
        _ if inside => format!(" change {at} of {all} "),
        _ => format!(" after change {at} of {all} "),
    };
    let hints = [("↑", around.above, "above"), ("↓", around.below, "below")];
    let hints =
        hints.map(|(arrow, hint, side)| hint.map(|(count, line)| (arrow, count, side, line)));
    let long =
        hints.map(|hint| hint.map(|(arrow, count, side, _)| format!("{arrow} {count} {side} ")));
    let short = hints.map(|hint| hint.map(|(arrow, count, ..)| format!("{arrow}{count} ")));
    let width = |here: &str, said: &[Option<String>]| {
        let said = said.iter().flatten().map(|said| said.chars().count());
        here.chars().count() + said.sum::<usize>()
    };
    let room = usize::from(area.width);
    let (here, said) = if width(&here, &long) <= room {
        (here, long)
    } else if width(&here, &short) <= room {
        (here, short)
    } else {
        // The number is the last to go, as the hints are what can be clicked.
        let here = format!(" {at}/{all} ");
        let fits = width(&here, &short) <= room;
        (if fits { here } else { " ".to_owned() }, short)
    };
    let mut x = area.x;
    let mut put = |said: &str, color: Color| {
        let width = said.chars().count() as u16;
        let place = Rect::new(x, area.y, width, 1).intersection(area);
        frame.render_widget(said.fg(color), place);
        x = x.saturating_add(width);
        place
    };
    put(&here, color);
    let mut places = Vec::new();
    for (said, hint) in said.iter().zip(hints) {
        if let (Some(said), Some((.., line))) = (said, hint) {
            places.push((put(said, AMBER), Action::Line(line)));
        }
    }
    places
}

/// What the marked words of a help text look like: `# ` starts a heading.
fn help(text: &'static str) -> Vec<Line<'static>> {
    text.lines()
        .map(|line| match line.strip_prefix("# ") {
            Some(heading) => Line::from(format!(" {heading}").bold().fg(ACCENT)),
            None => Line::from(format!(" {line}")),
        })
        .collect()
}

/// The same details as `--version`, in a box as wide as they need.
fn draw_version(frame: &mut Frame) {
    let lines: Vec<Line> = version::DETAILS.lines().map(Line::from).collect();
    let longest = lines.iter().map(Line::width).max().unwrap_or(0) as u16;
    let width = frame.area().width.min(longest + 4);
    // What follows on another row starts below the values.
    let rows = lines.iter().enumerate().flat_map(|(at, line)| {
        let values = if at == 0 { 0 } else { "commit:  ".len() };
        wrap(line, values, width.saturating_sub(4))
    });
    let rows: Vec<Line> = rows.collect();
    let height = Constraint::Length(rows.len() as u16 + 2);
    let area = frame.area().centered(Constraint::Length(width), height);
    let block = pane(" countersign ".to_owned(), ACCENT).padding(Padding::horizontal(1));
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(rows).block(block), area);
}

/// Ask why, and say what the answer will do.
fn draw_reason(frame: &mut Frame, kind: Kind, reason: &str) {
    let (title, color, about) = match kind {
        Kind::Withdraw => (" Withdraw the last audit ", RED, WITHDRAWING),
        _ => (" Waive this version ", PEACH, WAIVING),
    };
    draw_question(frame, title.to_owned(), color, about, "Why? ", reason);
}

/// Say why something closed by itself, in its place.
fn draw_closed(frame: &mut Frame, why: &str) {
    let text = format!("{why}. What was open about it is closed, and nothing was done.");
    let width = frame.area().width.min(74);
    let text = wrap(&Line::from(text), 0, width.saturating_sub(4));
    let height = Constraint::Length(text.len() as u16 + 2);
    let area = frame.area().centered(Constraint::Length(width), height);
    frame.render_widget(Clear, area);
    let block = pane(" This changed ".to_owned(), AMBER).padding(Padding::horizontal(1));
    frame.render_widget(Paragraph::new(text).block(block), area);
}

/// A box with a text about a question, and the answer typed so far.
fn draw_question(
    frame: &mut Frame,
    title: String,
    color: Color,
    about: &str,
    ask: &'static str,
    answer: &str,
) {
    // Spaces at the end are not kept, and there is one after every word while it is being typed.
    let typed = answer.trim_end_matches(' ');
    let shown = visible_line(typed) + &answer[typed.len()..];
    let mut text: Vec<Line> = about.lines().map(|line| line.fg(MUTED).into()).collect();
    text.push(Line::default());
    text.push(Line::from(vec![
        ask.fg(color),
        shown.into(),
        "▏".fg(ACCENT),
    ]));
    let width = frame.area().width.min(74);
    let inner = width.saturating_sub(4);
    let text: Vec<Line> = text.iter().flat_map(|line| wrap(line, 0, inner)).collect();
    let rows = text.len() as u16;
    let area = frame
        .area()
        .centered(Constraint::Length(width), Constraint::Length(rows + 2));
    frame.render_widget(Clear, area);
    let block = pane(title, color).padding(Padding::horizontal(1));
    // A long answer keeps its end in view, where it is being typed.
    let over = rows.saturating_sub(area.height.saturating_sub(2));
    frame.render_widget(Paragraph::new(text).scroll((over, 0)).block(block), area);
}

/// The title of the preview in rows of its own, or none when the border of `area` has room for it.
///
/// They take half of the pane at most, or three rows. Past that a row of `…` stands for the middle.
fn title_rows(title: &str, area: Rect) -> Vec<Line<'static>> {
    let width = area.width.saturating_sub(2);
    if wrap(&Line::from(format!(" {title} ")), 0, width).len() == 1 {
        return Vec::new();
    }
    let mut rows = wrap(&Line::from(title), 0, width);
    cut(&mut rows, (area.height.saturating_sub(2) / 2).max(3));
    rows
}

/// Leave at most `most` rows, and one at least. A row of `…` stands for the ones taken out.
///
/// The last row stays where there is room for one on each side of the `…`.
fn cut(rows: &mut Vec<Line<'_>>, most: u16) {
    let most = usize::from(most).max(1);
    if rows.len() > most {
        let after = usize::from(most > 2);
        let taken = most - 1 - after..rows.len() - after;
        rows.splice(taken, [Line::from("…".fg(MUTED))]);
    }
}

/// The line, or as much of it as fits in `width` and a `…`.
fn cut_to(line: Line<'_>, width: u16) -> Line<'_> {
    if wrap(&line, 0, width).len() == 1 {
        return line;
    }
    let mut cut = wrap(&line, 0, width.saturating_sub(1)).swap_remove(0);
    cut.push_span("…".fg(MUTED));
    cut
}

/// How many of `what` there are, in words.
fn count(number: usize, what: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {what}{plural}")
}

/// These paths with commas between them.
fn named(paths: &[String]) -> String {
    /// More than this many are only counted, so that the rest of the message stays in view.
    const NAMED: usize = 5;
    let named = paths.iter().take(NAMED).map(|path| visible_path(path));
    let mut named = named.collect::<Vec<_>>().join(", ");
    if paths.len() > NAMED {
        named += &format!(" and {} more", paths.len() - NAMED);
    }
    named
}

/// Which files lost their marks, in a sentence.
fn lost_marks(paths: &[String]) -> String {
    format!("{} changed and lost the mark.", named(paths))
}

fn pane(title: String, color: Color) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(color))
        .title(title)
}

/// Folders first at each level, in the order the rows are drawn.
fn tree(files: &[File]) -> Vec<Node> {
    #[derive(Default)]
    struct Folder {
        folders: BTreeMap<String, Folder>,
        files: Vec<(String, usize)>,
    }
    fn walk(
        folder: Folder,
        prefix: &str,
        parent: Option<usize>,
        files: &[File],
        nodes: &mut Vec<Node>,
    ) {
        let depth = parent.map_or(0, |index: usize| nodes[index].depth + 1);
        for (name, inner) in folder.folders {
            let path = format!("{prefix}{name}/");
            let index = nodes.len();
            nodes.push(Node {
                name,
                path: path.clone(),
                depth,
                parent,
                file: None,
                open: false,
                locked: 0,
                waiting: 0,
                reviewed: false,
            });
            walk(inner, &path, Some(index), files, nodes);
            let (mut locked, mut waiting, mut open) = (0, 0, false);
            for file in nodes[index..].iter().filter_map(|node| node.file) {
                let is = &files[file];
                open |= is.tier.reviewed() || is.blocks();
                locked += usize::from(is.blocks() || is.tier == Tier::Locked);
                waiting += usize::from(files[file].blocks());
            }
            let node = &mut nodes[index];
            (node.locked, node.waiting) = (locked, waiting);
            (node.open, node.reviewed) = (open, open);
        }
        for (name, file) in folder.files {
            nodes.push(Node {
                path: files[file].entry.path.clone(),
                name,
                depth,
                parent,
                file: Some(file),
                open: false,
                locked: 0,
                waiting: 0,
                reviewed: files[file].tier.reviewed() || files[file].blocks(),
            });
        }
    }
    let mut root = Folder::default();
    for (index, file) in files.iter().enumerate() {
        let mut folder = &mut root;
        let mut parts = file.entry.path.split('/').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_some() {
                folder = folder.folders.entry(part.to_owned()).or_default();
            } else {
                folder.files.push((part.to_owned(), index));
            }
        }
    }
    let mut nodes = Vec::new();
    walk(root, "", None, files, &mut nodes);
    nodes
}

/// Open the review of what is checked out, or of `rev`.
/// How long a change that was noticed may wait to be shown.
const TICK: Duration = Duration::from_millis(200);

/// Everything a review shows. The second part is for a review of what is checked out.
type Read = (Report, Option<Checkout>);

fn read(repo: &Repo, rev: Option<&str>) -> Result<Read> {
    let config = Config::parse(&audit::read(repo, CONFIG)?)?;
    let report = audit::report(repo, &config, rev.unwrap_or("HEAD"))?;
    let checkout = match rev {
        Some(_) => None,
        None => Some(repo.checkout()?),
    };
    Ok((report, checkout))
}

pub fn run(repo: Repo, rev: Option<&str>, mut key: Option<PathBuf>) -> Result<()> {
    let root = repo.root.clone();
    let memory = Memory::here()?;
    let show = |(report, checkout): Read| {
        let app = App::new(Repo { root: root.clone() }, report, rev.unwrap_or("HEAD"));
        let app = match checkout {
            Some(checkout) => app.on(checkout),
            None => app,
        };
        app.remembering(memory.clone())
    };
    let open = || read(&Repo { root: root.clone() }, rev).and_then(show);
    let mut app = open()?;
    // Somebody else may have signed the list.
    app.switch_key(&mut key);
    app.read_names();
    let watch = {
        let (one, two) = (root.clone(), root.clone());
        let revs = [rev.map(str::to_owned), rev.map(str::to_owned)];
        let [first, second] = revs;
        Watch::start(
            watch::PAUSE,
            move || {
                watch::look(
                    &Repo { root: one.clone() },
                    first.as_deref().unwrap_or("HEAD"),
                )
            },
            move || read(&Repo { root: two.clone() }, second.as_deref()),
        )?
    };
    let mut is_watching = true;
    let reload = |app: &mut App| match open() {
        Ok(fresh) => {
            watch.was_read();
            let old = std::mem::replace(app, fresh);
            let lost = app.resume(old);
            let marks = (!lost.is_empty()).then(|| lost_marks(&lost));
            let lost: Vec<String> = marks.into_iter().chain(app.undo.said_dropped()).collect();
            if lost.is_empty() {
                (GREEN, "Read the checkout again.".to_owned())
            } else {
                let lost = lost.join(" ");
                (AMBER, format!("Read the checkout again. {lost}"))
            }
        }
        // Go on with what was read before, marks included.
        Err(err) => (RED, format!("{err:#}")),
    };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(std::io::stdout(), DisableMouseCapture);
        hook(info);
    }));
    let mut terminal = start();
    let result = loop {
        if let Err(err) = terminal.draw(|frame| app.draw(frame)) {
            break Err(err.into());
        }
        let flow = loop {
            if let Some(new) = watch.take() {
                match new.and_then(show) {
                    Ok(new) => {
                        app.update(new);
                    }
                    Err(err) => app.keep(&err),
                }
                break Ok(Flow::Stay);
            }
            if is_watching && watch.has_ended() {
                is_watching = false;
                // What it said when it broke is on the screen.
                terminal = start();
                let text = "This no longer notices changes. Press r to read the checkout again.";
                app.message = Some((RED, text.to_owned()));
                break Ok(Flow::Stay);
            }
            // The outline has how often each name is used once they are read.
            if app.take_names() {
                break Ok(Flow::Stay);
            }
            match event::poll(TICK) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => break Err(err),
            }
            match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => break Ok(app.key(key)),
                // Every move of the mouse is an event too, and none of them changes the screen.
                Ok(Event::Mouse(mouse)) if !is_move(mouse.kind) => break Ok(app.mouse(mouse)),
                Ok(Event::Resize(..)) => break Ok(Flow::Stay),
                Ok(_) => {}
                Err(err) => break Err(err),
            }
        };
        let flow = match flow {
            Ok(flow) => flow,
            Err(err) => break Err(err.into()),
        };
        match flow {
            Flow::Stay => {}
            Flow::Quit => break Ok(()),
            Flow::Reload => app.message = Some(reload(&mut app)),
            Flow::Configured(file) => {
                let (color, read) = reload(&mut app);
                let text = format!("Wrote {file}. Review and sign it before a release. {read}");
                app.message = Some((color, text));
            }
            Flow::Undone => {
                let said = app.message.take().map_or(String::new(), |(_, said)| said);
                let (color, read) = reload(&mut app);
                app.message = Some((color, format!("{said} {read}")));
            }
            Flow::Rotate(file) => {
                // As for signing.
                stop();
                let step = rotation(&app.repo, key.as_deref(), &file, None);
                terminal = start();
                app.rotate(step);
            }
            Flow::Trusted => {
                let (_, read) = reload(&mut app);
                let text = format!("You trust these signers now, on this computer. {read}");
                app.message = Some((GREEN, text));
            }
            Flow::Edit => {
                let Some((file, line)) = app.editing() else {
                    continue;
                };
                let done = editor::editor(&app.repo).and_then(|editor| {
                    if !editor.takes_terminal() {
                        editor.open(&file, line)?;
                        let text = "Opened in your editor. What you save shows up here by itself.";
                        return Ok((GREEN, text.to_owned()));
                    }
                    stop();
                    let done = editor.wait(&file, line);
                    terminal = start();
                    done.map(|()| reload(&mut app))
                });
                app.message = Some(done.unwrap_or_else(|err| (RED, format!("{err:#}"))));
            }
            Flow::Sign => {
                // The agent or ssh-keygen may need to ask for a passphrase or a touch.
                stop();
                let signed = sign(&mut app, key.as_deref());
                watch.was_read();
                match signed {
                    Ok(count) => match open() {
                        Ok(fresh) => {
                            watch.was_read();
                            let old = std::mem::replace(&mut app, fresh);
                            app.after_signing(old, count);
                            app.switch_key(&mut key);
                        }
                        Err(err) => break Err(err),
                    },
                    Err(err) => app.message = Some((RED, format!("{err:#}"))),
                }
                terminal = start();
            }
        }
    };
    stop();
    result
}

fn is_move(kind: MouseEventKind) -> bool {
    matches!(
        kind,
        MouseEventKind::Moved | MouseEventKind::Drag(_) | MouseEventKind::Up(_)
    )
}

fn start() -> ratatui::DefaultTerminal {
    let mut terminal = ratatui::init();
    // Not every terminal hands over an empty screen after another program used it.
    let _ = terminal.clear();
    // Everything works from the keyboard as well, so a terminal without a mouse is no error.
    let _ = execute!(std::io::stdout(), EnableMouseCapture);
    terminal
}

fn stop() {
    let _ = execute!(std::io::stdout(), DisableMouseCapture);
    ratatui::restore();
}

fn sign(app: &mut App, key: Option<&Path>) -> Result<usize> {
    let key = match key {
        Some(key) => key.to_owned(),
        None => key_file(&app.repo)?,
    };
    println!("Signing {} files with {}", app.marked(), key.display());
    app.sign(&key)
}

/// The same, with the list of signers in a record of its own when it retires `key`, after all that this key
/// approves.
///
/// That record names those of `key` that still count. It cannot name itself, so nothing else may be in it.
fn apart(mut bodies: Vec<Body>, key: &str) -> Vec<Body> {
    let retires = |body: &Body| body.frozen.iter().any(|frozen| frozen.key == key);
    let Some(at) = bodies.iter().position(retires) else {
        return bodies;
    };
    let mut list = bodies[at].clone();
    list.files.retain(|pin| pin.path == SIGNERS);
    list.removed.clear();
    let rest = &mut bodies[at];
    rest.files.retain(|pin| pin.path != SIGNERS);
    rest.frozen.clear();
    if rest.files.is_empty() && rest.removed.is_empty() {
        bodies.remove(at);
    }
    // Withdrawals stay last, so that nothing covers what they take back.
    let end = bodies.iter().position(|body| body.kind == Kind::Withdraw);
    bodies.insert(end.unwrap_or(bodies.len()), list);
    let mut last = None;
    for body in &mut bodies {
        *body = body.clone().after(last);
        last = Some(body.created);
    }
    bodies
}
