//! A box that says what a name is: where it is defined, the comment above that, and its signature.
//!
//! What it says can be followed. Another name opens a box of its own, and a place opens the file there.

use std::ops::Range;

use countersign_core::visible::{in_word, original};

use super::*;
use crate::code::words;
use crate::index::{Definition, Index, Place};
use crate::preview::shown_at;

/// How many definitions a box has at most.
const MOST: usize = 20;
/// Where a line goes on that takes more than one row.
const INDENT: usize = 4;

/// What defines a name, while that is shown.
pub(super) struct Defined {
    title: String,
    lines: Vec<(String, Color)>,
    links: Vec<Link>,
    /// Which of the links is chosen.
    at: usize,
    /// The first row on the screen, and how many fit.
    top: usize,
    height: usize,
    /// Whether the chosen link has to be on the screen. Scrolling may leave it behind.
    follow: bool,
    /// Where the box and the links in it were drawn last.
    area: Rect,
    places: Vec<(Rect, usize)>,
    /// The files it is about, and those that the boxes before it are.
    pub(super) about: Vec<About>,
    /// The boxes that led to this one.
    before: Vec<Self>,
}

/// Something in the box to go to, and where that is: which line, and what part of it.
struct Link {
    line: usize,
    part: Range<usize>,
    to: Target,
}

/// Some cells of a row that belong to a link.
struct Part {
    row: usize,
    cells: Range<u16>,
    link: usize,
}

#[derive(Clone)]
enum Target {
    /// Where this name is defined.
    Place(Place, String),
    /// A name, and what the code says it belongs to.
    Name(String, Option<String>),
}

impl Defined {
    fn new(name: &str, found: &[Definition], index: &Index) -> Self {
        let shown = visible_line(name);
        let title = match found.len() {
            1 => format!(" {shown} "),
            many => format!(" {shown}: {many} definitions "),
        };
        let mut lines = Vec::new();
        let mut links = Vec::new();
        for Definition { place, signature } in found.iter().take(MOST) {
            if !lines.is_empty() {
                lines.push((String::new(), MUTED));
            }
            let to = format!("{}:{}", visible_path(&place.path), place.line);
            links.push(Link {
                line: lines.len(),
                part: 0..to.len(),
                to: Target::Place(place.clone(), name.to_owned()),
            });
            lines.push((format!("{to}  {}", place.what().trim_end()), MUTED));
            let doc = signature.doc.iter().map(|line| (line, MUTED));
            let signature = signature.lines.iter().map(|line| (line, Color::Reset));
            for (text, color) in doc.chain(signature) {
                let shown = format!("  {}", visible_line(text));
                let named = names_in(&shown, name, place.within.as_deref(), index);
                links.extend(named.into_iter().map(|(part, to)| Link {
                    line: lines.len(),
                    part,
                    to,
                }));
                lines.push((shown, color));
            }
        }
        if found.len() > MOST {
            let more = found.len() - MOST;
            lines.push((String::new(), MUTED));
            let more = format!("and {more} more, which `countersign define` prints too");
            lines.push((more, MUTED));
        }
        Self {
            title,
            lines,
            links,
            at: 0,
            top: 0,
            height: 1,
            follow: true,
            area: Rect::default(),
            places: Vec::new(),
            about: Vec::new(),
            before: Vec::new(),
        }
    }

    pub(super) fn on_key(&self, key: KeyCode, ctrl: bool) -> Option<Action> {
        let page = self.height as isize;
        Some(match key {
            KeyCode::Char('o') if ctrl => Action::Back,
            KeyCode::Backspace => Action::Back,
            _ if ctrl => return None,
            KeyCode::Tab => Action::Name { forward: true },
            KeyCode::BackTab => Action::Name { forward: false },
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => Action::Accept,
            KeyCode::Esc | KeyCode::Char('h' | 'q' | 'p') | KeyCode::Left => Action::Close,
            KeyCode::Char('j') | KeyCode::Down => Action::Scroll(1),
            KeyCode::Char('k') | KeyCode::Up => Action::Scroll(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => Action::Scroll(page),
            KeyCode::PageUp => Action::Scroll(-page),
            KeyCode::Char('g') | KeyCode::Home => Action::Scroll(isize::MIN),
            KeyCode::Char('G') | KeyCode::End => Action::Scroll(isize::MAX),
            _ => return None,
        })
    }

    /// What a click at a cell of the screen does.
    pub(super) fn on_click(&self, at: Position) -> Option<Action> {
        if !self.area.contains(at) {
            return Some(Action::Close);
        }
        let mut places = self.places.iter();
        let link = places.find(|(place, _)| place.contains(at));
        link.map(|(_, link)| Action::Choose(*link))
    }

    /// The lines in rows of `width` cells, and where the links are in those.
    fn rows(&self, width: u16) -> (Vec<Line<'static>>, Vec<Part>) {
        let (mut rows, mut parts) = (Vec::new(), Vec::new());
        for (line, (text, color)) in self.lines.iter().enumerate() {
            let links = self.links.iter().enumerate();
            let links: Vec<_> = links.filter(|(_, link)| link.line == line).collect();
            let mut spans = Vec::new();
            let mut end = 0;
            for (index, Link { part, .. }) in &links {
                spans.push(text[end..part.start].to_owned().fg(*color));
                let link = text[part.clone()].to_owned();
                spans.push(if *index == self.at {
                    link.fg(SELECTED).bg(ACCENT)
                } else {
                    link.fg(ACCENT).underlined()
                });
                end = part.end;
            }
            spans.push(text[end..].to_owned().fg(*color));
            let mut at = 0;
            for (nth, row) in wrap(&Line::from(spans), INDENT, width)
                .into_iter()
                .enumerate()
            {
                let mut x = 0;
                for (first, span) in row.spans.iter().enumerate() {
                    let cells = span.width() as u16;
                    // The indent of a later row and what fills up a short one are not in the text.
                    let is_text = (nth == 0 || first > 0) && !span.content.starts_with(GAP);
                    if is_text {
                        let mut here = links.iter();
                        if let Some((link, _)) = here.find(|(_, link)| link.part.contains(&at)) {
                            parts.push(Part {
                                row: rows.len(),
                                cells: x..x + cells,
                                link: *link,
                            });
                        }
                        at += span.content.len();
                    }
                    x += cells;
                }
                rows.push(row);
            }
        }
        (rows, parts)
    }
}

/// The names in `shown`, a line about `own`, that are defined here too, and where each is in it. `Self` is
/// what `own` is `within`.
fn names_in(
    shown: &str,
    own: &str,
    within: Option<&str>,
    index: &Index,
) -> Vec<(Range<usize>, Target)> {
    let (said, moves) = original(shown);
    let link = |at: Range<usize>| {
        let name = &said[at.clone()];
        let owner = said[..at.start].strip_suffix("::");
        let owner = owner.map(|before| &before[before.trim_end_matches(in_word).len()..]);
        let owner = match owner.filter(|owner| !owner.is_empty()) {
            Some("Self") => within,
            owner => owner,
        };
        let is_here = index.has(name) && owner.is_none_or(|owner| index.knows(owner));
        (name != own && is_here).then(|| {
            let part = shown_at(&moves, at.start)..shown_at(&moves, at.end);
            let to = Target::Name(name.to_owned(), owner.map(str::to_owned));
            (part, to)
        })
    };
    let names = words(&said, |_| false).into_iter();
    names.filter_map(link).collect()
}

impl App {
    /// Show what defines the chosen name, which is that of the outline while it has the keys.
    pub(super) fn define(&mut self) {
        if !self.outlining {
            self.define_picked();
        } else if let Some(name) = self.outlined_name() {
            self.open_definition(&name.name, name.within.as_deref());
        }
    }

    /// The same for the name that was chosen in the text.
    pub(super) fn define_picked(&mut self) {
        let Some(picked) = self.picked() else {
            return;
        };
        if self.file_at(picked.name()).is_some() {
            let name = visible_path(picked.name());
            let text = format!("{name} is a file, which has no definition.");
            self.message = Some((AMBER, text));
            return;
        }
        let owner = self.owner_of(&picked);
        self.open_definition(picked.name(), owner.as_deref());
    }

    /// Open the box about `name`, or say why there is none. Says whether it opened.
    fn open_definition(&mut self, name: &str, owner: Option<&str>) -> bool {
        let Some(index) = self.index() else {
            return false;
        };
        let from = self.nodes[self.selected].path.clone();
        match index.explained(name, owner, &from) {
            Ok(found) => {
                let mut open = Defined::new(name, &found, &index);
                let paths = found.iter().take(MOST).map(|found| &found.place.path);
                let paths: BTreeSet<&String> = paths.chain([&from]).collect();
                open.about = paths.into_iter().filter_map(|p| self.about(p)).collect();
                self.mode = Mode::Define(Box::new(open));
                true
            }
            Err(why) => {
                self.message = Some((AMBER, why));
                false
            }
        }
    }

    /// What `action` does while the box is open.
    pub(super) fn in_definition(&mut self, mut open: Box<Defined>, action: Action) -> Flow {
        match action {
            Action::Close => return Flow::Stay,
            Action::Accept => return self.follow_link(open),
            Action::Choose(link) if link < open.links.len() => {
                open.at = link;
                return self.follow_link(open);
            }
            Action::Back => match open.before.pop() {
                Some(mut last) => {
                    last.before = open.before;
                    open = Box::new(last);
                }
                None => {
                    let text = "This is the name you began with.".to_owned();
                    self.message = Some((AMBER, text));
                }
            },
            Action::Name { forward } => {
                let all = open.links.len();
                open.at = (open.at + if forward { 1 } else { all - 1 }) % all;
                open.follow = true;
            }
            Action::Scroll(by) => {
                open.top = open.top.saturating_add_signed(by);
                open.follow = false;
            }
            _ => {}
        }
        self.mode = Mode::Define(open);
        Flow::Stay
    }

    /// Go to what the chosen link names.
    fn follow_link(&mut self, mut open: Box<Defined>) -> Flow {
        match open.links[open.at].to.clone() {
            Target::Place(place, name) => self.jump_to(&place, &name),
            Target::Name(name, owner) => {
                if self.open_definition(&name, owner.as_deref())
                    && let Mode::Define(next) = &mut self.mode
                {
                    // Going back shows those again.
                    next.about.extend_from_slice(&open.about);
                    next.before = std::mem::take(&mut open.before);
                    next.before.push(*open);
                } else {
                    self.mode = Mode::Define(open);
                }
            }
        }
        Flow::Stay
    }

    pub(super) fn draw_definition(&mut self, frame: &mut Frame) {
        let Mode::Define(open) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let width = screen.width.saturating_sub(8).min(110);
        let (rows, parts) = open.rows(width.saturating_sub(4));
        let most = usize::from(screen.height * 3 / 4).max(3);
        let height = (rows.len() + 2).min(most) as u16;
        let area = screen.centered(Constraint::Length(width), Constraint::Length(height));
        let more = if rows.len() + 2 > most {
            "↑ ↓ for more "
        } else {
            ""
        };
        let title = Line::from(format!("{}{more}", open.title));
        let block = pane(String::new(), ACCENT)
            .title(cut_to(title, width.saturating_sub(2)))
            .padding(Padding::horizontal(1));
        let inner = block.inner(area);
        frame.render_widget(Clear, area);
        frame.render_widget(block, area);
        open.area = area;
        // Without a row to draw in, it still scrolls as if it had one.
        open.height = usize::from(inner.height).max(1);
        let chosen = parts.iter().find(|part| part.link == open.at);
        if let Some(Part { row, .. }) = chosen.filter(|_| open.follow) {
            open.top = open.top.clamp((row + 1).saturating_sub(open.height), *row);
        }
        open.top = open.top.min(rows.len().saturating_sub(open.height));
        let (top, shown) = (open.top, rows.into_iter().skip(open.top));
        for (place, row) in inner.rows().zip(shown) {
            frame.render_widget(row, place);
        }
        let on_screen = parts.into_iter().filter_map(|Part { row, cells, link }| {
            let place = inner.rows().nth(row.checked_sub(top)?)?;
            let place = Rect {
                x: place.x + cells.start,
                width: cells.end - cells.start,
                ..place
            };
            Some((place.intersection(inner), link))
        });
        open.places = on_screen.collect();
    }
}
