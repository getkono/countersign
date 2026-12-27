//! The right-hand pane: the diff since the last audit, or the whole file when there was none.

use std::path::Path;
use std::sync::LazyLock;

use karet_core::{Highlights, ThemeRole, TokenSpan};
use karet_diff::view::{DiffPalette, pad_diff_lines, unified_lines};
use karet_diff::{DiffOptions, PreparedDiff, diff_text};
use karet_editor::{Editor, EditorState};
use karet_syntax::LayeredHighlighter;
use karet_text::TextBuffer;
use karet_theme::Theme;
use karet_treesitter::{LayeredParser, language_id_from_path};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, StatefulWidget, Widget};

use crate::audit::File;
use crate::git::{Entry, Repo};

static THEME: LazyLock<Theme> = LazyLock::new(Theme::dark);

enum Body {
    Note(String),
    File {
        buffer: TextBuffer,
        highlights: Highlights,
        state: Box<EditorState>,
    },
    Diff {
        lines: Vec<Line<'static>>,
        /// `lines` broken to fit `width`, so nothing sits past the edge of the pane.
        rows: Vec<Line<'static>>,
        width: u16,
        top: usize,
    },
}

pub struct Preview {
    pub title: String,
    body: Body,
    height: usize,
}

impl Preview {
    pub fn note(title: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            body: Body::Note(note.into()),
            height: 0,
        }
    }

    pub fn load(repo: &Repo, file: &File) -> Self {
        let path = &file.entry.path;
        if file.gone {
            return Self::removed(repo, file);
        }
        if file.entry.mode == "160000" {
            return Self::note(path, format!("Submodule at commit {}", file.entry.blob));
        }
        // The control files may not be committed yet, so they are read from disk.
        let new = if path.starts_with(".countersign/") {
            std::fs::read(repo.root.join(path)).map_err(Into::into)
        } else {
            repo.blob(&file.entry.blob)
        };
        let old = file.base().map(|base| repo.blob(base)).transpose();
        let (new, old) = match (new, old) {
            (Ok(new), Ok(old)) => (new, old),
            (Err(err), _) | (_, Err(err)) => return Self::note(path, format!("{err:#}")),
        };
        let mode = if file.entry.mode == "100644" {
            String::new()
        } else {
            format!("  mode {}", file.entry.mode)
        };
        if new.contains(&0) || old.as_ref().is_some_and(|old| old.contains(&0)) {
            let note = format!("Binary file, {} bytes. Blob {}", new.len(), file.entry.blob);
            return Self::note(format!("{path}{mode}"), note);
        }
        let new = visible(&String::from_utf8_lossy(&new));
        let (title, body) = match old {
            Some(old) => {
                let old = visible(&String::from_utf8_lossy(&old));
                if old == new {
                    return Self::note(
                        path,
                        "Same content as the last audit. Its mode changed, or it was removed and is back.",
                    );
                }
                (
                    format!("{path}{mode}  since last audit"),
                    Body::Diff {
                        lines: diff(path, &old, &new),
                        rows: Vec::new(),
                        width: 0,
                        top: 0,
                    },
                )
            }
            None => (
                format!("{path}{mode}"),
                Body::File {
                    highlights: highlight(path, &new),
                    buffer: TextBuffer::from_text(&new),
                    state: Box::new(EditorState::new()),
                },
            ),
        };
        Self {
            title,
            body,
            height: 0,
        }
    }

    /// What was last recorded at a path that is gone, as lines taken out.
    fn removed(repo: &Repo, file: &File) -> Self {
        let Entry {
            path, mode, blob, ..
        } = &file.entry;
        let title = format!("{path}  mode {mode}  removed");
        if mode == "160000" {
            return Self::note(title, format!("Removed submodule at commit {blob}"));
        }
        let old = match repo.blob(blob) {
            Ok(old) => old,
            Err(err) => return Self::note(title, format!("{err:#}")),
        };
        if old.is_empty() {
            return Self::note(title, "The removed file was empty.");
        }
        if old.contains(&0) {
            let note = format!("Removed binary file, {} bytes. Blob {blob}", old.len());
            return Self::note(title, note);
        }
        let old = visible(&String::from_utf8_lossy(&old));
        Self {
            title,
            body: Body::Diff {
                lines: diff(path, &old, ""),
                rows: Vec::new(),
                width: 0,
                top: 0,
            },
            height: 0,
        }
    }

    pub fn scroll(&mut self, by: isize) {
        match &mut self.body {
            Body::Note(_) => {}
            Body::File { buffer, state, .. } => {
                state.scroll_rows(buffer, &[], true, by as i32);
            }
            Body::Diff { top, .. } => *top = top.saturating_add_signed(by),
        }
    }

    pub fn page(&self) -> isize {
        (self.height / 2).max(1) as isize
    }

    pub fn render(&mut self, area: Rect, buf: &mut Buffer) {
        self.height = area.height.into();
        match &mut self.body {
            Body::Note(note) => Paragraph::new(note.as_str())
                .wrap(ratatui::widgets::Wrap { trim: false })
                .render(area, buf),
            Body::File {
                buffer,
                highlights,
                state,
            } => {
                Editor::new(buffer)
                    .theme(&THEME)
                    .highlights(highlights)
                    .word_wrap(true)
                    .read_only(true)
                    .render(area, buf, state);
            }
            Body::Diff {
                lines,
                rows,
                width,
                top,
            } => {
                if *width != area.width {
                    *width = area.width;
                    *rows = lines
                        .iter()
                        .flat_map(|line| wrap(line, area.width))
                        .collect();
                    pad_diff_lines(rows, area.width);
                }
                *top = (*top).min(rows.len().saturating_sub(self.height));
                let end = rows.len().min(*top + self.height);
                Paragraph::new(rows[*top..end].to_vec()).render(area, buf);
            }
        }
    }
}

/// Break `line` into rows of at most `width` cells, keeping its colors.
fn wrap(line: &Line<'static>, width: u16) -> Vec<Line<'static>> {
    let mut rows = vec![Vec::new()];
    let mut used = 0;
    for grapheme in line.styled_graphemes(Style::default()) {
        let span = Span::styled(grapheme.symbol.to_owned(), grapheme.style);
        if used + span.width() > usize::from(width) && used > 0 {
            rows.push(Vec::new());
            used = 0;
        }
        used += span.width();
        if let Some(row) = rows.last_mut() {
            row.push(span);
        }
    }
    rows.into_iter().map(Line::from).collect()
}

/// Spell out characters a terminal hides, so nothing in the file can go unseen.
///
/// Covers control characters and the invisible and direction-changing ones behind "Trojan Source".
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, c) in text.char_indices() {
        match c {
            '\n' => out.push(c),
            '\t' => out.push_str("⇥   "),
            '\r' if text[index + 1..].starts_with('\n') => out.push('␍'),
            '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e0fff}' => out.push_str(&format!("⟨U+{:04X}⟩", c as u32)),
            _ if c.is_control() => out.push_str(&format!("⟨U+{:04X}⟩", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

fn highlight(path: &str, text: &str) -> Highlights {
    language_id_from_path(Path::new(path))
        .and_then(|language| LayeredParser::new().parse(language, text).ok())
        .map(|tree| LayeredHighlighter::new().highlight(&tree, text))
        .unwrap_or_default()
}

fn tokens(path: &str, text: &str) -> Vec<Vec<TokenSpan>> {
    let highlights = highlight(path, text);
    let mut spans = highlights.all().iter().peekable();
    let mut start = 0;
    text.split_inclusive('\n')
        .map(|line| {
            let end = start + line.trim_end_matches('\n').len();
            let mut row = Vec::new();
            while let Some(found) = spans.peek() {
                let (from, to) = (found.span.start.0, found.span.end.0);
                if from >= end {
                    break;
                }
                if to > start {
                    row.push(TokenSpan {
                        start: from.max(start) - start,
                        end: to.min(end) - start,
                        token: found.token,
                    });
                }
                if to > end {
                    break;
                }
                spans.next();
            }
            start += line.len();
            row
        })
        .collect()
}

fn diff(path: &str, old: &str, new: &str) -> Vec<Line<'static>> {
    let options = DiffOptions {
        path_hint: Some(path.to_owned()),
        ..DiffOptions::default()
    };
    let prepared = PreparedDiff::new(
        diff_text(old, new, &options),
        tokens(path, old),
        tokens(path, new),
    );
    let role = |role| THEME.role(role).to_ratatui();
    unified_lines(
        &prepared,
        &DiffPalette {
            foreground: role(ThemeRole::Foreground),
            added_bg: Color::Rgb(30, 50, 38),
            added_emphasis_bg: Color::Rgb(44, 88, 58),
            removed_bg: Color::Rgb(58, 32, 40),
            removed_emphasis_bg: Color::Rgb(104, 46, 60),
            plain_emphasis_bg: Color::Rgb(49, 50, 68),
            add_marker: crate::tui::GREEN,
            remove_marker: crate::tui::RED,
            gutter: crate::tui::MUTED,
            header: crate::tui::ACCENT,
            dim: crate::tui::MUTED,
            token_fg: &|token| THEME.color(token).to_ratatui(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_spelled_out() {
        assert_eq!(
            visible("a\u{202e}b\u{1b}[0m\u{200b}\n"),
            "a⟨U+202E⟩b⟨U+001B⟩[0m⟨U+200B⟩\n"
        );
        assert_eq!(visible("\tx\r\n"), "⇥   x␍\n");
        assert_eq!(visible("naïve 行数\n"), "naïve 行数\n");
    }

    #[test]
    fn wrapping_loses_nothing() {
        let line = Line::from(vec![Span::raw("ab"), Span::raw("行c"), Span::raw("def")]);
        let rows: Vec<String> = wrap(&line, 3).iter().map(Line::to_string).collect();
        assert_eq!(rows, ["ab", "行c", "def"]);
        assert_eq!(wrap(&Line::default(), 3).len(), 1);
    }

    #[test]
    fn tokens_stay_inside_their_lines() {
        let text = "/* a\n b */\nfn main() {}\n";
        for (line, row) in text.lines().zip(tokens("a.rs", text)) {
            assert!(!row.is_empty());
            assert!(
                row.iter()
                    .all(|span| span.start <= span.end && span.end <= line.len())
            );
        }
    }
}
