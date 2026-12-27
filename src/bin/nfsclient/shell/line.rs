//! Command-line tokenizing, option letters and the `*` / `?` matcher.

use std::fmt;
use std::ops::Deref;

/// One word of a command. It reads as its text (quotes and backslashes
/// removed) and remembers which `*` and `?` were typed unquoted, because only
/// those are wildcards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Word {
    text: String,
    /// Byte positions in `text` of the wildcards, in ascending order.
    wildcards: Vec<usize>,
}

impl Word {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Adds a character that stands for itself.
    fn push_literal(&mut self, c: char) {
        self.text.push(c);
    }

    /// Adds a character typed outside quotes, where `*` and `?` are wildcards.
    fn push_unquoted(&mut self, c: char) {
        if matches!(c, '*' | '?') {
            self.wildcards.push(self.text.len());
        }
        self.text.push(c);
    }

    /// True when the word contains wildcards.
    pub fn is_pattern(&self) -> bool {
        !self.wildcards.is_empty()
    }

    /// Splits a path with wildcards into its directory part (with the trailing
    /// `/`) and the pattern for the final component. `None` when the word has
    /// no wildcards; an error when the directory part has some.
    pub fn split_pattern(&self) -> Result<Option<(&str, Vec<Glob>)>, &'static str> {
        let Some(&first) = self.wildcards.first() else {
            return Ok(None);
        };
        let start = self.text.rfind('/').map_or(0, |i| i + 1);
        if first < start {
            return Err("wildcards are only supported in the last path component");
        }
        let (dir, name) = self.text.split_at(start);
        let pattern = name
            .char_indices()
            .map(|(i, c)| match c {
                '*' if self.wildcards.contains(&(start + i)) => Glob::Any,
                '?' if self.wildcards.contains(&(start + i)) => Glob::One,
                c => Glob::Char(c),
            })
            .collect();
        Ok(Some((dir, pattern)))
    }
}

/// A word that stands for itself, without wildcards.
impl From<&str> for Word {
    fn from(text: &str) -> Self {
        Word {
            text: text.to_string(),
            wildcards: Vec::new(),
        }
    }
}

impl Deref for Word {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

/// Compares the text, so a quoted option is still an option.
impl PartialEq<str> for Word {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<&str> for Word {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// One element of a pattern for [`glob_match`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glob {
    /// `*`: any run of characters.
    Any,
    /// `?`: one character.
    One,
    /// This character itself.
    Char(char),
}

/// Splits `input` into commands (separated by unquoted `;` or newlines), each
/// split into words. Supports "double" quotes (with `\"` and `\\` escapes),
/// 'single' quotes (literal) and backslash escapes outside quotes. Any of these
/// keeps `*` and `?` from being wildcards. Commands with no words are dropped.
pub fn parse_script(input: &str) -> Result<Vec<Vec<Word>>, String> {
    let mut commands = Vec::new();
    let mut words: Vec<Word> = Vec::new();
    let mut word: Option<Word> = None;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => end_word(&mut words, &mut word),
            ';' | '\n' => {
                end_word(&mut words, &mut word);
                if !words.is_empty() {
                    commands.push(std::mem::take(&mut words));
                }
            }
            '\\' => {
                let next = chars.next().unwrap_or('\\');
                word.get_or_insert_default().push_literal(next);
            }
            '\'' => {
                let buf = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => buf.push_literal(ch),
                        None => return Err("unterminated single quote".into()),
                    }
                }
            }
            '"' => {
                let buf = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.peek().copied() {
                            Some(n @ ('"' | '\\')) => {
                                buf.push_literal(n);
                                chars.next();
                            }
                            _ => buf.push_literal('\\'),
                        },
                        Some(ch) => buf.push_literal(ch),
                        None => return Err("unterminated double quote".into()),
                    }
                }
            }
            _ => word.get_or_insert_default().push_unquoted(c),
        }
    }
    end_word(&mut words, &mut word);
    if !words.is_empty() {
        commands.push(words);
    }
    Ok(commands)
}

fn end_word(words: &mut Vec<Word>, word: &mut Option<Word>) {
    if let Some(w) = word.take() {
        words.push(w);
    }
}

/// Arguments of one command after option parsing.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    flags: String,
    pub positional: Vec<Word>,
}

impl Args {
    pub fn has(&self, flag: char) -> bool {
        self.flags.contains(flag)
    }
}

/// Parses `-abc` option clusters, where each letter must be in `allowed`.
/// `--` ends options; a lone `-` is a positional argument.
pub fn parse_args(words: &[Word], allowed: &str) -> Result<Args, String> {
    let mut args = Args::default();
    let mut options_done = false;
    for w in words {
        if options_done || w == "-" || !w.starts_with('-') {
            args.positional.push(w.clone());
        } else if w == "--" {
            options_done = true;
        } else {
            for ch in w[1..].chars() {
                if !allowed.contains(ch) {
                    return Err(format!("invalid option -- '{ch}'"));
                }
                args.flags.push(ch);
            }
        }
    }
    Ok(args)
}

/// Shell-style matching of `*` (any run) and `?` (one character). A leading
/// dot in a name must be matched by a leading dot in the pattern.
pub fn glob_match(p: &[Glob], name: &str) -> bool {
    let n: Vec<char> = name.chars().collect();
    if n.first() == Some(&'.') && p.first() != Some(&Glob::Char('.')) {
        return false;
    }
    let (mut pi, mut ni) = (0, 0);
    // Position of the last '*' seen, and the name index it currently absorbs up to.
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && p[pi] == Glob::Any {
            star = Some((pi, ni));
            pi += 1;
        } else if pi < p.len() && (p[pi] == Glob::One || p[pi] == Glob::Char(n[ni])) {
            pi += 1;
            ni += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            star = Some((sp, sn + 1));
            ni = sn + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == Glob::Any {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(cmds: &[Vec<Word>]) -> Vec<Vec<&str>> {
        cmds.iter()
            .map(|c| c.iter().map(Word::as_str).collect())
            .collect()
    }

    #[test]
    fn splits_words_and_commands() {
        let cmds = parse_script("ls  -l ;pwd\n  get a b ; ; ").unwrap();
        assert_eq!(
            words(&cmds),
            vec![vec!["ls", "-l"], vec!["pwd"], vec!["get", "a", "b"]]
        );
        assert!(parse_script("   ;; \n").unwrap().is_empty());
    }

    #[test]
    fn double_quotes_keep_spaces_and_semicolons() {
        let cmds = parse_script(r#"put "my file.txt" "dir; x""#).unwrap();
        assert_eq!(words(&cmds), vec![vec!["put", "my file.txt", "dir; x"]]);
    }

    #[test]
    fn double_quotes_honor_only_quote_and_backslash_escapes() {
        let cmds = parse_script(r#"echo "a\"b" "c\\d" "e\nf""#).unwrap();
        assert_eq!(words(&cmds), vec![vec!["echo", "a\"b", "c\\d", "e\\nf"]]);
    }

    #[test]
    fn single_quotes_are_literal() {
        let cmds = parse_script(r"cat 'a\b' 'x y;z'").unwrap();
        assert_eq!(words(&cmds), vec![vec!["cat", r"a\b", "x y;z"]]);
    }

    #[test]
    fn backslash_escapes_outside_quotes() {
        let cmds = parse_script(r"mv a\ b c\;d").unwrap();
        assert_eq!(words(&cmds), vec![vec!["mv", "a b", "c;d"]]);
    }

    #[test]
    fn empty_quotes_make_an_empty_argument() {
        let cmds = parse_script(r#"ln -s "" x"#).unwrap();
        assert_eq!(words(&cmds), vec![vec!["ln", "-s", "", "x"]]);
    }

    #[test]
    fn unterminated_quotes_are_errors() {
        assert!(parse_script("ls 'abc").is_err());
        assert!(parse_script("ls \"abc").is_err());
    }

    #[test]
    fn option_clusters_and_positionals() {
        let w = ["-lr", "--", "-odd", "-"].map(Word::from);
        let a = parse_args(&w, "lr").unwrap();
        assert!(a.has('l') && a.has('r') && !a.has('x'));
        assert_eq!(a.positional, vec!["-odd", "-"]);
        let bad = [Word::from("-x")];
        assert_eq!(parse_args(&bad, "lr").unwrap_err(), "invalid option -- 'x'");
    }

    #[test]
    fn only_unquoted_wildcards_make_a_pattern() {
        let word = |s: &str| parse_script(s).unwrap()[0][0].clone();
        for quoted in ["'a*b?'", "\"a*b?\"", r"a\*b\?", "a'*'b\"?\""] {
            let w = word(quoted);
            assert_eq!(w.as_str(), "a*b?", "{quoted}");
            assert!(!w.is_pattern(), "{quoted}");
            assert_eq!(w.split_pattern(), Ok(None), "{quoted}");
        }
        assert_eq!(
            word(r#""a\*""#).as_str(),
            r"a\*",
            "double quotes keep a backslash before *"
        );
        // Positions count bytes, so text before a wildcard may be non-ASCII.
        assert_eq!(
            word("'é*/é*'*?").split_pattern(),
            Ok(Some((
                "é*/",
                vec![Glob::Char('é'), Glob::Char('*'), Glob::Any, Glob::One]
            )))
        );
        assert!(word("a*/'b*'").split_pattern().is_err());
    }

    #[test]
    fn glob_matching() {
        fn glob_match(pattern: &str, name: &str) -> bool {
            let word = &parse_script(pattern).unwrap()[0][0];
            let (_, glob) = word.split_pattern().unwrap().unwrap();
            super::glob_match(&glob, name)
        }
        assert!(glob_match("*.txt", "a.txt"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*a*b*", "xxaYYbzz"));
        assert!(!glob_match("*.txt", "a.txt.bak"));
        assert!(glob_match("file*", "file"));
        assert!(!glob_match("*", ".hidden"), "dotfiles need an explicit dot");
        assert!(glob_match(".*", ".hidden"));
        assert!(glob_match("*é", "café"));
        assert!(glob_match("'*'*", "*x") && !glob_match("'*'*", "ax"));
        assert!(glob_match("'?'*", "?x") && !glob_match("'?'*", "ax"));
        assert!(glob_match("'.'*", ".hidden"), "a quoted dot is still a dot");
    }
}
