//! The tree on the left, what changed since the last audit on the right.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use karet_filetype::{IconStyle, chevron};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Padding, Paragraph};

use crate::audit::{self, File, Report, State};
use crate::config::{CONFIG, Config, SIGNERS, Tier};
use crate::git::Repo;
use crate::preview::{Preview, visible_path, wrap};
use crate::record::{self, Body, Kind};

pub const ACCENT: Color = Color::Rgb(137, 180, 250);
pub const GREEN: Color = Color::Rgb(166, 209, 137);
pub const RED: Color = Color::Rgb(243, 139, 168);
pub const MUTED: Color = Color::Rgb(127, 132, 156);
const AMBER: Color = Color::Rgb(249, 226, 175);
const PEACH: Color = Color::Rgb(250, 179, 135);
const SELECTED: Color = Color::Rgb(49, 50, 68);

const HELP: &str = "\
j k  ↓ ↑        move
h l  ← →        close, open
g G             top, bottom
space           open or close a folder
E C             open all, close all
n N             next, previous file to review
J K             scroll the file
ctrl-d ctrl-u   half a page of the file

a               mark as audited, or unmark
w               waive with a reason
x               withdraw the last audit, with a reason
s               sign everything marked
q               quit

✓ audited    ● changed    ◆ never audited
~ waived     ! changed, never blocks
✗ removed    ⊘ withdrawn
· outside every scope";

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
}

#[derive(Clone)]
enum Mark {
    Audit,
    Waive(String),
}

enum Mode {
    Browse,
    Help,
    /// Why the selected file is waived, or its last audit withdrawn.
    Reason(Kind, String),
    Leave,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Flow {
    Stay,
    Quit,
    Sign,
}

pub struct App {
    repo: Repo,
    title: String,
    report: Report,
    nodes: Vec<Node>,
    selected: usize,
    top: usize,
    marks: BTreeMap<usize, Mark>,
    /// Reasons to withdraw the last audited version. That version may not be the one a mark is for.
    withdrawals: BTreeMap<usize, String>,
    preview: Option<Preview>,
    mode: Mode,
    message: Option<(Color, String)>,
}

impl App {
    pub fn new(repo: Repo, report: Report, base: &str) -> Self {
        let name = repo.root.file_name().unwrap_or_default().to_string_lossy();
        let commit = &report.commit[..report.commit.len().min(9)];
        let title = format!("{name}  {base} @ {commit}");
        let nodes = tree(&report.files);
        let mut app = Self {
            repo,
            title,
            report,
            nodes,
            selected: 0,
            top: 0,
            marks: BTreeMap::new(),
            withdrawals: BTreeMap::new(),
            preview: None,
            mode: Mode::Browse,
            message: None,
        };
        app.seek(true, true);
        app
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
        if index != self.selected {
            self.selected = index;
            self.preview = None;
        }
    }

    fn step(&mut self, by: isize) {
        let rows = self.rows();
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

    /// Go to the next file that still needs a decision, opening the folders above it.
    fn seek(&mut self, forward: bool, include_current: bool) {
        let len = self.nodes.len();
        let waiting = |index: &usize| {
            self.nodes[*index].file.is_some_and(|file| {
                self.report.files[file].needs_review() && !self.marks.contains_key(&file)
            })
        };
        let first = usize::from(!include_current);
        let found = (first..len + first)
            .map(|by| {
                if forward {
                    (self.selected + by) % len
                } else {
                    (self.selected + len - by % len) % len
                }
            })
            .find(waiting);
        let Some(found) = found else {
            if !include_current {
                self.message = Some((GREEN, "Nothing left to review.".to_owned()));
            }
            return;
        };
        let mut parent = self.nodes[found].parent;
        while let Some(index) = parent {
            self.nodes[index].open = true;
            parent = self.nodes[index].parent;
        }
        self.select(found);
    }

    fn current(&self) -> Option<(usize, &File)> {
        let file = self.nodes.get(self.selected)?.file?;
        Some((file, &self.report.files[file]))
    }

    /// The file a mark would apply to, or a message saying why there is none.
    fn markable(&mut self, kind: Kind) -> Option<usize> {
        let problem = match self.current() {
            None => "Select a file. Folders cannot be marked, because their files would go unread.",
            Some((_, file)) if file.tier == Tier::Outside => "This file is outside every scope.",
            Some((_, file)) if matches!(file.state, State::Audited { .. }) => {
                "This content is already audited."
            }
            Some((_, file)) if kind == Kind::Waive && file.entry.path == SIGNERS => {
                "Signers must be audited, not waived."
            }
            Some((_, file))
                if kind == Kind::Waive && matches!(file.state, State::Withdrawn { .. }) =>
            {
                "This content was withdrawn. Only a new audit covers it again."
            }
            Some((index, _)) => return Some(index),
        };
        self.message = Some((AMBER, problem.to_owned()));
        None
    }

    /// Whether the selected file has an audit to withdraw, or a message saying why not.
    fn withdrawable(&mut self) -> Option<usize> {
        let problem = match self.current() {
            None => "Select a file to withdraw its last audit.",
            Some((_, file)) if file.tier == Tier::Outside => "This file is outside every scope.",
            Some((index, file)) if file.audited.is_some() => return Some(index),
            Some(_) => "There is no audit to withdraw here.",
        };
        self.message = Some((AMBER, problem.to_owned()));
        None
    }

    /// The files something will be signed about.
    fn marked(&self) -> usize {
        let both = self.withdrawals.keys();
        self.marks.len() + both.filter(|file| !self.marks.contains_key(file)).count()
    }

    pub fn key(&mut self, key: KeyEvent) -> Flow {
        self.message = None;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            return Flow::Quit;
        }
        match std::mem::replace(&mut self.mode, Mode::Browse) {
            Mode::Browse => {}
            Mode::Help => return Flow::Stay,
            Mode::Leave => {
                return if key.code == KeyCode::Char('y') {
                    Flow::Quit
                } else {
                    Flow::Stay
                };
            }
            Mode::Reason(kind, mut reason) => {
                match key.code {
                    KeyCode::Esc => return Flow::Stay,
                    KeyCode::Enter if !reason.trim().is_empty() => {
                        if let Some((index, _)) = self.current() {
                            let reason = reason.trim().to_owned();
                            if kind == Kind::Withdraw {
                                // Stay here: what replaced that version may still need review.
                                self.withdrawals.insert(index, reason);
                            } else {
                                self.marks.insert(index, Mark::Waive(reason));
                                self.seek(true, true);
                            }
                        }
                        return Flow::Stay;
                    }
                    KeyCode::Backspace => {
                        reason.pop();
                    }
                    KeyCode::Char(c) if !ctrl => reason.push(c),
                    _ => {}
                }
                self.mode = Mode::Reason(kind, reason);
                return Flow::Stay;
            }
        }
        let page = self.preview.as_ref().map_or(1, Preview::page);
        match key.code {
            KeyCode::Char('d') if ctrl => self.scroll(page),
            KeyCode::Char('u') if ctrl => self.scroll(-page),
            KeyCode::Char('q') if self.marked() == 0 => return Flow::Quit,
            KeyCode::Char('q') => self.mode = Mode::Leave,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('j') | KeyCode::Down => self.step(1),
            KeyCode::Char('k') | KeyCode::Up => self.step(-1),
            KeyCode::PageDown => self.step(20),
            KeyCode::PageUp => self.step(-20),
            KeyCode::Char('g') | KeyCode::Home => self.step(isize::MIN),
            KeyCode::Char('G') | KeyCode::End => self.step(isize::MAX),
            KeyCode::Char('J') => self.scroll(1),
            KeyCode::Char('K') => self.scroll(-1),
            KeyCode::Char('n') => self.seek(true, false),
            KeyCode::Char('N') => self.seek(false, false),
            KeyCode::Char('E') => self.nodes.iter_mut().for_each(|node| node.open = true),
            KeyCode::Char('C') => {
                self.nodes.iter_mut().for_each(|node| node.open = false);
                while let Some(parent) = self.nodes[self.selected].parent {
                    self.select(parent);
                }
            }
            KeyCode::Char(' ') | KeyCode::Enter => {
                let node = &mut self.nodes[self.selected];
                node.open = !node.open;
            }
            KeyCode::Char('l') | KeyCode::Right => {
                let node = &mut self.nodes[self.selected];
                if node.file.is_none() && node.open {
                    self.step(1);
                } else {
                    node.open = true;
                }
            }
            KeyCode::Char('h') | KeyCode::Left => {
                let node = &mut self.nodes[self.selected];
                if node.file.is_none() && node.open {
                    node.open = false;
                } else if let Some(parent) = node.parent {
                    self.select(parent);
                }
            }
            KeyCode::Char('a') => {
                if let Some(index) = self.markable(Kind::Audit) {
                    if matches!(self.marks.get(&index), Some(Mark::Audit)) {
                        self.marks.remove(&index);
                    } else {
                        self.marks.insert(index, Mark::Audit);
                        self.seek(true, true);
                    }
                }
            }
            KeyCode::Char('w') => {
                if let Some(index) = self.markable(Kind::Waive)
                    && self.marks.remove(&index).is_none()
                {
                    self.mode = Mode::Reason(Kind::Waive, String::new());
                }
            }
            KeyCode::Char('x') => {
                if let Some(index) = self.withdrawable()
                    && self.withdrawals.remove(&index).is_none()
                {
                    self.mode = Mode::Reason(Kind::Withdraw, String::new());
                }
            }
            KeyCode::Char('s') if self.marked() == 0 => {
                self.message = Some((AMBER, "Mark files with `a` first.".to_owned()));
            }
            KeyCode::Char('s') if !self.signers_settled() => {
                let text = format!("Mark {SIGNERS} too: until it is signed, no signature counts.");
                self.message = Some((AMBER, text));
            }
            KeyCode::Char('s') => return Flow::Sign,
            _ => {}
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

    fn scroll(&mut self, by: isize) {
        if let Some(preview) = &mut self.preview {
            preview.scroll(by);
        }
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

    pub fn draw(&mut self, frame: &mut Frame) {
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let [left, right] =
            Layout::horizontal([Constraint::Percentage(38), Constraint::Fill(1)]).areas(body);
        self.draw_header(frame, header);
        self.draw_tree(frame, left);
        self.draw_preview(frame, right);
        self.draw_footer(frame, footer);
        if matches!(self.mode, Mode::Help) {
            let area = frame
                .area()
                .centered(Constraint::Length(58), Constraint::Length(23));
            frame.render_widget(Clear, area);
            let block = pane(" keys ".to_owned(), ACCENT).padding(Padding::uniform(1));
            frame.render_widget(Paragraph::new(HELP).block(block), area);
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
            .filter(|file| matches!(file.state, State::Waived { .. }))
            .count();
        let mut spans = vec![
            " countersign ".bold().fg(Color::Rgb(17, 17, 27)).bg(ACCENT),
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
        let height = usize::from(inner.height).max(1);
        self.top = self.top.clamp((at + 1).saturating_sub(height), at);
        for (row, index) in rows.iter().skip(self.top).take(height).enumerate() {
            let area = Rect {
                y: inner.y + row as u16,
                height: 1,
                ..inner
            };
            let (left, right) = self.row(*index);
            let right = right.right_aligned();
            let [name, count] = Layout::horizontal([
                Constraint::Fill(1),
                Constraint::Length(right.width() as u16 + 1),
            ])
            .areas(area);
            // A name too long for its row says so. The preview has all of it.
            if wrap(&left, 0, name.width).len() > 1 {
                let mut cut = wrap(&left, 0, name.width.saturating_sub(1)).swap_remove(0);
                cut.push_span("…".fg(MUTED));
                frame.render_widget(cut, name);
            } else {
                frame.render_widget(left, name);
            }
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
            (State::Outside, _) => ("·", MUTED),
            (State::Audited { .. }, _) => ("✓", GREEN),
            (State::Waived { .. }, _) => ("~", PEACH),
            (_, Tier::Warn) => ("!", PEACH),
            _ if file_state.gone => ("✗", RED),
            (State::Withdrawn { .. }, _) => ("⊘", RED),
            (State::Changed { .. }, _) => ("●", AMBER),
            (State::New, _) => ("◆", ACCENT),
        };
        let name = Span::raw(format!(" {}", visible_path(&node.name)));
        let name = if file_state.tier == Tier::Outside {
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
        (
            Line::from(vec![indent, " ".into(), glyph.fg(color), name]),
            Line::from(vec![withdraw.fg(RED), mark]),
        )
    }

    fn draw_preview(&mut self, frame: &mut Frame, area: Rect) {
        if self.preview.is_none() {
            let preview = match self.current() {
                Some((_, file)) => Preview::load(&self.repo, file),
                None => {
                    let node = &self.nodes[self.selected];
                    let note = match (node.locked, node.waiting) {
                        (0, _) => "Nothing in this folder is in a scope.".to_owned(),
                        (all, 0) => format!("All {all} files in scope are settled."),
                        (all, waiting) => format!("{waiting} of {all} files need review."),
                    };
                    Preview::note(visible_path(&node.path), note)
                }
            };
            self.preview = Some(preview);
        }
        let Some(preview) = &mut self.preview else {
            return;
        };
        let rows = title_rows(&preview.title, area);
        let title = if rows.is_empty() {
            format!(" {} ", preview.title)
        } else {
            String::new()
        };
        let block = pane(title, MUTED);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let [head, rule, body] = Layout::vertical([
            Constraint::Length(rows.len() as u16),
            Constraint::Length(u16::from(!rows.is_empty())),
            Constraint::Fill(1),
        ])
        .areas(inner);
        frame.render_widget(Paragraph::new(rows), head);
        frame.render_widget("─".repeat(rule.width.into()).fg(MUTED), rule);
        preview.render(body, frame.buffer_mut());
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        let line = match (&self.mode, &self.message) {
            (Mode::Reason(kind, reason), _) => Line::from(vec![
                match kind {
                    Kind::Withdraw => " Reason for withdrawing the last audit: ".fg(RED),
                    _ => " Reason for waiving: ".fg(PEACH),
                },
                reason.as_str().into(),
                "▏".fg(ACCENT),
                "  enter to confirm, esc to cancel".fg(MUTED),
            ]),
            (Mode::Leave, _) => {
                Line::from(" Quit without signing what you marked? y to quit".fg(AMBER))
            }
            (_, Some((color, message))) => Line::from(format!(" {message}").fg(*color)),
            _ => {
                let about = match self.current().map(|(_, file)| (&file.state, file.gone)) {
                    Some((State::Changed { on, .. }, true)) => {
                        format!("removed since the audit of {on}")
                    }
                    Some((State::New, true)) => "removed, no audit of it counts".to_owned(),
                    Some((State::Waived { by, on, reason }, true)) => {
                        format!("removal waived by {by} on {on}: {reason}")
                    }
                    Some((State::Audited { by, on }, _)) => format!("audited by {by} on {on}"),
                    Some((State::Waived { by, on, reason }, false)) => {
                        format!("waived by {by} on {on}: {reason}")
                    }
                    Some((State::Changed { on, .. }, false)) => {
                        format!("changed since the audit of {on}")
                    }
                    Some((State::Withdrawn { by, on, reason, .. }, _)) => {
                        format!("withdrawn by {by} on {on}: {reason}")
                    }
                    Some((State::New, false)) => "never audited".to_owned(),
                    Some((State::Outside, _)) => "outside every scope".to_owned(),
                    None => String::new(),
                };
                let mut spans = Vec::new();
                let current = self.current().map(|(_, file)| file);
                let withdrawable = current
                    .is_some_and(|file| file.tier != Tier::Outside && file.audited.is_some());
                for (key, does) in [
                    ("a", "audited"),
                    ("w", "waive"),
                    ("x", "withdraw"),
                    ("n", "next"),
                    ("?", "help"),
                ] {
                    if key == "x" && !withdrawable {
                        continue;
                    }
                    spans.push(format!(" {key} ").fg(ACCENT));
                    spans.push(format!("{does} ").fg(MUTED));
                }
                if self.marked() > 0 {
                    spans.push(
                        format!(" s sign {} marked ", self.marked())
                            .fg(GREEN)
                            .bold(),
                    );
                }
                spans.push(format!("  {about}").fg(MUTED));
                Line::from(spans)
            }
        };
        frame.render_widget(line, area);
    }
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
    let most = usize::from(area.height.saturating_sub(2) / 2).max(3);
    if rows.len() > most {
        rows.splice(most - 2..rows.len() - 1, [Line::from("…".fg(MUTED))]);
    }
    rows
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
            });
            walk(inner, &path, Some(index), files, nodes);
            let (mut locked, mut waiting, mut open) = (0, 0, false);
            for file in nodes[index..].iter().filter_map(|node| node.file) {
                open |= files[file].tier != Tier::Outside;
                locked += usize::from(files[file].tier == Tier::Locked);
                waiting += usize::from(files[file].blocks());
            }
            let node = &mut nodes[index];
            (node.locked, node.waiting, node.open) = (locked, waiting, open);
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

/// Open the review of the branch the config names.
pub fn run(repo: Repo, rev: Option<&str>, key: Option<PathBuf>) -> Result<()> {
    let open = |repo: Repo| -> Result<(App, String)> {
        let config = Config::parse(&audit::read(&repo, CONFIG)?)?;
        let base = rev.unwrap_or(&config.base).to_owned();
        let report = audit::report(&repo, &config, &base)?;
        Ok((App::new(repo, report, &base), base))
    };
    let root = repo.root.clone();
    let (mut app, _) = open(repo)?;
    let mut terminal = ratatui::init();
    let result = loop {
        if let Err(err) = terminal.draw(|frame| app.draw(frame)) {
            break Err(err.into());
        }
        let key_event = match event::read() {
            Ok(Event::Key(event)) if event.kind == KeyEventKind::Press => event,
            Ok(_) => continue,
            Err(err) => break Err(err.into()),
        };
        match app.key(key_event) {
            Flow::Stay => {}
            Flow::Quit => break Ok(()),
            Flow::Sign => {
                // ssh-keygen may need to ask for a passphrase or a touch.
                ratatui::restore();
                let signed = sign(&app, key.as_deref());
                let message = match signed {
                    Ok(count) => match open(Repo { root: root.clone() }) {
                        Ok((fresh, _)) => {
                            app = fresh;
                            let files = if count == 1 { "file" } else { "files" };
                            let text = format!(
                                "Signed {count} {files}. Commit .countersign/ to share it."
                            );
                            (GREEN, text)
                        }
                        Err(err) => break Err(err),
                    },
                    Err(err) => (RED, format!("{err:#}")),
                };
                app.message = Some(message);
                terminal = ratatui::init();
            }
        }
    };
    ratatui::restore();
    result
}

fn sign(app: &App, key: Option<&Path>) -> Result<usize> {
    let key = match key {
        Some(key) => key.to_owned(),
        None => app
            .repo
            .line(&["config", "--type=path", "--get", "countersign.key"])
            .map(PathBuf::from)
            .ok()
            .context("no signing key; pass --key or run `git config countersign.key <path>`")?,
    };
    println!("Signing {} files with {}", app.marked(), key.display());
    for body in app.bodies() {
        record::sign(&app.repo, &key, &body, |key| {
            app.report.signers.contains_key(key)
        })?;
    }
    Ok(app.marked())
}
