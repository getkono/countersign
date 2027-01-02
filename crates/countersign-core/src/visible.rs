//! Text as the screen has it, with what a terminal hides spelled out.

use unicode_width::UnicodeWidthStr;

/// Spell out what a terminal hides, so nothing in the file can go unseen.
///
/// Two different contents never come out the same. Every stand-in starts with `⟨`, `⇥` or `␍`, and
/// where the file itself has one of those, or a `GAP`, it is spelled out too.
pub fn visible(content: impl AsRef<[u8]>) -> String {
    let content = content.as_ref();
    let mut out = String::with_capacity(content.len());
    for chunk in content.utf8_chunks() {
        let text = chunk.valid();
        let mut word_end = 0;
        let mut ascii_word = false;
        let mut spaces_end = 0;
        let mut ends_line = false;
        for (index, c) in text.char_indices() {
            if index >= word_end {
                let rest = &text[index..];
                let word = &rest[..rest.find(|c| !in_word(c)).unwrap_or(rest.len())];
                word_end = index + word.len();
                ascii_word = word.contains(|c: char| c.is_ascii_alphabetic());
            }
            if c == ' ' && index >= spaces_end {
                let after = text[index..].trim_start_matches(' ');
                spaces_end = text.len() - after.len();
                ends_line = after.starts_with('\n');
            }
            match c {
                '\n' => out.push(c),
                '\t' => out.push_str("⇥   "),
                '\r' if text[index + 1..].starts_with('\n') => out.push('␍'),
                ' ' if ends_line => out.push_str("⟨U+0020⟩"),
                _ if is_stand_in(c) || is_hidden(c) || ascii_word && LOOKALIKES.contains(c) => {
                    out.push_str(&format!("⟨U+{:04X}⟩", c as u32));
                }
                _ => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("⟨{byte:02X}⟩"));
        }
    }
    if !content.is_empty() && !content.ends_with(b"\n") {
        out.push_str("⟨no newline⟩");
    }
    out
}

/// Spell out what a terminal hides in `text`, as `visible` does, but on one line: a line break is
/// spelled out too.
///
/// Only for the screen: what is signed and compared has the text as it is.
pub fn visible_line(text: &str) -> String {
    let mut shown = visible(format!("{text}\n"));
    shown.pop();
    shown.replace('\n', "⟨U+000A⟩")
}

/// Spell out what a terminal hides in a path, each name in it as `visible_line` does.
pub fn visible_path(path: &str) -> String {
    path.split('/')
        .map(visible_line)
        .collect::<Vec<_>>()
        .join("/")
}

/// Cyrillic and Greek letters drawn like an ASCII one. In a word that has ASCII letters too, they are
/// spelled out.
const LOOKALIKES: &str = "АВЕЅІЈКМНОРСТУХѴҮӀԌԚԜаеорсухѕіјѵүһӏԁԛԝΑΒΕΖΗΙΚΜΝΟΡΤΥΧϹͿονϲϳ";

pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// What stands in a cell left empty at the end of a row, where its line goes on in the next.
pub const GAP: char = '↴';

/// Whether the preview writes `c` for something else.
fn is_stand_in(c: char) -> bool {
    matches!(c, '⟨' | '⇥' | '␍' | GAP)
}

/// Whether a terminal would show nothing for `c`, a blank, or no shape of its own.
fn is_hidden(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    c.is_control()
        || matches!(c,
            // Default_Ignorable_Code_Point, which has the "Trojan Source" characters in it.
            '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
            // Letters and symbols that are blank.
            | '\u{2800}'
            | '\u{fffc}'
            | '\u{13441}'..='\u{13442}'
            | '\u{1d159}'
            // Format controls that only act on the text around them.
            | '\u{70f}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{13430}'..='\u{13440}'
            // Private use: whatever the font makes of it, often nothing.
            | '\u{e000}'..='\u{f8ff}'
            | '\u{f0000}'..='\u{10ffff}')
        // Every space and line separator but the ASCII ones.
        || c.is_whitespace()
        // What takes no cell is dropped on the way to the screen, unless it joins what is before it.
        || c.encode_utf8(&mut [0; 4]).width() == 0
}

/// Undo `visible`, with U+FFFD for each byte that is not UTF-8.
///
/// Beside the text is where it picks up again after each stand-in: its offset there, and in `shown`.
pub fn original(shown: &str) -> (String, Vec<(usize, usize)>) {
    let mut text = String::with_capacity(shown.len());
    let mut moves = Vec::new();
    let mut rest = shown;
    while let Some(at) = rest.find(is_stand_in) {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("⇥   ") {
            text.push('\t');
            rest = after;
        } else if let Some(after) = rest.strip_prefix('␍') {
            text.push('\r');
            rest = after;
        } else if let Some((name, after)) = rest.split_once('⟩') {
            if name == "⟨no newline" {
                return (text, moves);
            }
            let code = name.strip_prefix("⟨U+");
            let c = code.and_then(|code| char::from_u32(u32::from_str_radix(code, 16).ok()?));
            text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = after;
        } else {
            break;
        }
        moves.push((text.len(), shown.len() - rest.len()));
    }
    text.push_str(rest);
    (text, moves)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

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
    fn blank_characters_are_spelled_out() {
        let blank = "\u{a0}\u{115f}\u{1160}\u{2003}\u{2800}\u{3000}\u{3164}\u{ffa0}\u{e000}";
        for c in blank.chars() {
            assert_eq!(
                visible(format!("a{c}b\n")),
                format!("a⟨U+{:04X}⟩b\n", c as u32)
            );
        }
        // Composed and not, the same letter to look at.
        assert_eq!(visible("\u{e9} e\u{301}\n"), "\u{e9} e⟨U+0301⟩\n");
    }

    #[test]
    fn format_controls_without_a_shape_are_spelled_out() {
        for c in "\u{70f}"
            .chars()
            .chain('\u{fff9}'..='\u{fffb}')
            .chain('\u{13430}'..='\u{13442}')
        {
            assert_eq!(visible(format!("{c}\n")), format!("⟨U+{:04X}⟩\n", c as u32));
        }
        // These are drawn, though Unicode has them as format controls too.
        assert_eq!(visible("\u{600}\u{6dd}\n"), "\u{600}\u{6dd}\n");
    }

    #[test]
    fn letters_that_pass_for_ascii_are_spelled_out_among_ascii_ones() {
        assert_eq!(visible("is_\u{430}dmin()\n"), "is_⟨U+0430⟩dmin()\n");
        assert_eq!(visible("\u{39f}K \u{440}ay\n"), "⟨U+039F⟩K ⟨U+0440⟩ay\n");
        assert_eq!(
            visible("\u{4c0}f is_\u{4af} \u{474}ec \u{475}ec\n"),
            "⟨U+04C0⟩f is_⟨U+04AF⟩ ⟨U+0474⟩ec ⟨U+0475⟩ec\n"
        );
        let plain = "// просто текст, not а word; Δx = 2а\n";
        assert_eq!(visible(plain), plain);
    }

    #[test]
    fn bytes_that_are_not_utf8_are_spelled_out_one_by_one() {
        assert_eq!(visible(b"a\xff\xfeb\n"), "a⟨FF⟩⟨FE⟩b\n");
        // The start of a longer character, cut short.
        assert_eq!(visible(b"\xe2\x9f\n"), "⟨E2⟩⟨9F⟩\n");
        assert_eq!(visible("\u{fffd}\n"), "\u{fffd}\n");
    }

    #[test]
    fn stand_ins_in_the_file_are_spelled_out() {
        assert_eq!(visible("⇥   ␍\n"), "⟨U+21E5⟩   ⟨U+240D⟩\n");
        assert_eq!(visible("⟨FF⟩\n"), "⟨U+27E8⟩FF⟩\n");
        assert_eq!(visible("↴\n"), "⟨U+21B4⟩\n");
    }

    #[test]
    fn spaces_that_end_a_line_are_spelled_out() {
        assert_eq!(visible(" a b  \n"), " a b⟨U+0020⟩⟨U+0020⟩\n");
        assert_eq!(visible(" \n\t \n"), "⟨U+0020⟩\n⇥   ⟨U+0020⟩\n");
        // Something to see comes after these already.
        assert_eq!(visible("a \r\nb "), "a ␍\nb ⟨no newline⟩");
    }

    #[test]
    fn a_missing_last_newline_is_spelled_out() {
        assert_eq!(visible("a"), "a⟨no newline⟩");
        assert_eq!(visible("a\n"), "a\n");
        assert_eq!(visible(""), "");
    }

    /// Every way to put up to four of these pieces together.
    #[test]
    fn different_contents_are_never_shown_the_same() {
        let pieces: [&[u8]; 21] = [
            b"a",
            b" ",
            b"\t",
            b"\r",
            b"\n",
            b"\xff",
            b"\xfe",
            b"\xe2",
            b"\x9f",
            b"\xa8",
            "⟨".as_bytes(),
            "⟩".as_bytes(),
            "⇥".as_bytes(),
            "␍".as_bytes(),
            "⇥   ".as_bytes(),
            "⟨FF⟩".as_bytes(),
            "⟨U+000D⟩".as_bytes(),
            "⟨no newline⟩".as_bytes(),
            "\u{200b}".as_bytes(),
            "\u{fffd}".as_bytes(),
            "\u{430}".as_bytes(),
        ];
        let mut shown: HashMap<String, Vec<u8>> = HashMap::new();
        let mut contents = vec![Vec::new()];
        for _ in 0..4 {
            contents = contents
                .iter()
                .flat_map(|content| pieces.map(|piece| [content, piece].concat()))
                .collect();
            for content in &contents {
                let first = shown
                    .entry(visible(content))
                    .or_insert_with(|| content.clone());
                assert_eq!(first, content);
                let lossy: String = content
                    .utf8_chunks()
                    .flat_map(|chunk| {
                        let invalid = chunk.invalid().iter().map(|_| '\u{fffd}');
                        chunk.valid().chars().chain(invalid)
                    })
                    .collect();
                assert_eq!(original(&visible(content)).0, lossy);
            }
        }
    }

    #[test]
    fn hidden_characters_in_a_path_are_spelled_out() {
        for (path, shown) in [
            ("a/naïve 行.rs", "a/naïve 行.rs"),
            ("a/one\u{200b}.rs", "a/one⟨U+200B⟩.rs"),
            ("a\u{202e}/\u{1b}[0m.rs", "a⟨U+202E⟩/⟨U+001B⟩[0m.rs"),
            ("a/\u{43e}ne.rs", "a/⟨U+043E⟩ne.rs"),
            ("a /b ", "a⟨U+0020⟩/b⟨U+0020⟩"),
            ("a\nb\n/c", "a⟨U+000A⟩b⟨U+000A⟩/c"),
            // A folder, as the tree has it.
            ("a/b/", "a/b/"),
        ] {
            assert_eq!(visible_path(path), shown);
        }
    }

    #[test]
    fn different_paths_are_never_shown_the_same() {
        let pieces = [
            "a",
            " ",
            "\t",
            "\r",
            "\n",
            "/",
            "⟨",
            "⇥",
            "␍",
            "⇥   ",
            "⟨U+000A⟩",
            "\u{200b}",
        ];
        let mut shown: HashMap<String, String> = HashMap::new();
        let mut paths = vec![String::new()];
        for _ in 0..4 {
            paths = paths
                .iter()
                .flat_map(|path| pieces.map(|piece| format!("{path}{piece}")))
                .collect();
            for path in &paths {
                let seen = visible_path(path);
                assert!(!seen.contains('\n'), "{path:?}");
                assert_eq!(shown.entry(seen).or_insert_with(|| path.clone()), path);
            }
        }
    }
}
