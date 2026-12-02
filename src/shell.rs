#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ctx {
    Top,
    Func(String),
}

#[derive(Debug, Clone)]
pub struct Line {
    pub no: usize,
    pub text: String,
    pub ctx: Ctx,
    pub heredoc: bool,
    pub shown: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Q {
    None,
    Single,
    Double,
}

fn heredoc_tag(line: &str) -> Option<(String, bool)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut q = Q::None;
    while i + 1 < bytes.len() {
        let c = bytes[i];
        match q {
            Q::Single => {
                if c == b'\'' {
                    q = Q::None;
                }
            }
            Q::Double => {
                if c == b'\\' {
                    i += 1;
                } else if c == b'"' {
                    q = Q::None;
                }
            }
            Q::None => {
                if c == b'\\' {
                    i += 1;
                } else if c == b'\'' {
                    q = Q::Single;
                } else if c == b'"' {
                    q = Q::Double;
                } else if c == b'<' && bytes[i + 1] == b'<' && bytes.get(i + 2) != Some(&b'<') {
                    let mut j = i + 2;
                    let strip = bytes.get(j) == Some(&b'-');
                    if strip {
                        j += 1;
                    }
                    while bytes.get(j).is_some_and(|b| *b == b' ' || *b == b'\t') {
                        j += 1;
                    }
                    let quote = bytes.get(j).copied().filter(|b| *b == b'\'' || *b == b'"');
                    if quote.is_some() {
                        j += 1;
                    }
                    let start = j;
                    while bytes
                        .get(j)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                    {
                        j += 1;
                    }
                    if j > start {
                        return Some((line[start..j].to_string(), strip));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn strip_comment(line: &str, q: &mut Q) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match *q {
            Q::Single => {
                if c == '\'' {
                    *q = Q::None;
                }
                out.push(c);
            }
            Q::Double => {
                out.push(c);
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                } else if c == '"' {
                    *q = Q::None;
                }
            }
            Q::None => {
                if c == '#'
                    && prev.is_none_or(|p| p.is_whitespace() || p == ';' || p == '|' || p == '&')
                {
                    break;
                }
                out.push(c);
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        out.push(n);
                    }
                } else if c == '\'' {
                    *q = Q::Single;
                } else if c == '"' {
                    *q = Q::Double;
                }
            }
        }
        prev = out.chars().last();
    }
    out
}

fn braces(line: &str) -> i32 {
    let mut depth = 0;
    let mut q = Q::None;
    let mut esc = false;
    for c in line.chars() {
        if esc {
            esc = false;
            continue;
        }
        match q {
            Q::Single => {
                if c == '\'' {
                    q = Q::None;
                }
            }
            Q::Double => {
                if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    q = Q::None;
                }
            }
            Q::None => match c {
                '\\' => esc = true,
                '\'' => q = Q::Single,
                '"' => q = Q::Double,
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            },
        }
    }
    depth
}

fn func_start(line: &str) -> Option<String> {
    let t = line.trim_start();
    let t = t
        .strip_prefix("function ")
        .map(str::trim_start)
        .unwrap_or(t);
    let end = t
        .find(|c: char| {
            !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' || c == '.')
        })
        .unwrap_or(t.len());
    if end == 0 {
        return None;
    }
    let name = &t[..end];
    let rest = t[end..].trim_start();
    let rest = rest.strip_prefix("()").or_else(|| {
        let r = rest.strip_prefix('(')?.trim_start();
        r.strip_prefix(')')
    });
    match rest {
        Some(r)
            if r.trim_start().is_empty()
                || r.trim_start().starts_with('{')
                || r.trim_start().starts_with('(') =>
        {
            Some(name.to_string())
        }
        _ if line.trim_start().starts_with("function ") => Some(name.to_string()),
        _ => None,
    }
}

const MAX_JOIN: usize = 300;

fn array_open(acc: &str) -> bool {
    let t = acc.trim_start();
    let Some(i) = t.find("=(") else {
        return false;
    };
    let key = t[..i].trim_end_matches('+');
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let mut depth = 0i32;
    let mut q = Q::None;
    let mut esc = false;
    for c in t.chars() {
        if esc {
            esc = false;
            continue;
        }
        match q {
            Q::Single => {
                if c == '\'' {
                    q = Q::None;
                }
            }
            Q::Double => {
                if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    q = Q::None;
                }
            }
            Q::None => match c {
                '\\' => esc = true,
                '\'' => q = Q::Single,
                '"' => q = Q::Double,
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            },
        }
    }
    depth > 0
}

pub fn unquoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut q = Q::None;
    let mut esc = false;
    for c in text.chars() {
        if esc {
            esc = false;
            out.push(' ');
            continue;
        }
        match q {
            Q::Single => {
                if c == '\'' {
                    q = Q::None;
                }
                out.push(' ');
            }
            Q::Double => {
                if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    q = Q::None;
                }
                out.push(' ');
            }
            Q::None => match c {
                '\\' => {
                    esc = true;
                    out.push(' ');
                }
                '\'' => {
                    q = Q::Single;
                    out.push(' ');
                }
                '"' => {
                    q = Q::Double;
                    out.push(' ');
                }
                _ => out.push(c),
            },
        }
    }
    out
}

fn display_heredoc(start: &str) -> bool {
    let bare = unquoted(start);
    let first = bare.split_whitespace().next().unwrap_or("");
    matches!(first, "cat" | "less" | "more") && !bare.contains('>') && !bare.contains('|')
}

pub fn parse(text: &str) -> Vec<Line> {
    let text = text.replace("\r\n", "\n");
    let mut logical: Vec<(usize, String, u8)> = Vec::new();
    let mut acc: Option<(usize, String, usize)> = None;
    let mut heredoc: Option<(String, bool, bool)> = None;
    let mut q = Q::None;
    for (i, raw) in text.split('\n').enumerate() {
        let no = i + 1;
        if let Some((tag, strip, shown)) = &heredoc {
            let probe = if *strip {
                raw.trim_start_matches('\t')
            } else {
                raw
            };
            if probe.trim_end() == tag {
                heredoc = None;
            } else {
                logical.push((no, raw.to_string(), if *shown { 2 } else { 1 }));
            }
            continue;
        }
        let stripped = strip_comment(raw, &mut q);
        let (start, mut buf, count) = acc.take().unwrap_or((no, String::new(), 0));
        let count = count + 1;
        if stripped.ends_with('\\') && q != Q::Single && count < MAX_JOIN {
            buf.push_str(&stripped[..stripped.len() - 1]);
            buf.push(' ');
            acc = Some((start, buf, count));
            continue;
        }
        buf.push_str(&stripped);
        if count < MAX_JOIN {
            if q != Q::None {
                buf.push('\n');
                acc = Some((start, buf, count));
                continue;
            }
            if array_open(&buf) {
                buf.push('\n');
                acc = Some((start, buf, count));
                continue;
            }
        } else {
            q = Q::None;
        }
        if let Some((tag, strip)) = heredoc_tag(&buf) {
            heredoc = Some((tag, strip, display_heredoc(&buf)));
        }
        logical.push((start, buf, 0));
    }
    if let Some((start, buf, _)) = acc {
        logical.push((start, buf, 0));
    }
    let mut out = Vec::with_capacity(logical.len());
    let mut current: Option<(String, i32)> = None;
    let mut waiting: Option<String> = None;
    for (no, line, hd) in logical {
        if hd > 0 {
            let ctx = current
                .as_ref()
                .map_or(Ctx::Top, |(n, _)| Ctx::Func(n.clone()));
            out.push(Line {
                no,
                text: line,
                ctx,
                heredoc: true,
                shown: hd == 2,
            });
            continue;
        }
        if current.is_none() {
            if let Some(name) = func_start(&line).or_else(|| {
                waiting
                    .take()
                    .filter(|_| line.trim_start().starts_with('{'))
            }) {
                let d = braces(&line);
                if d > 0 {
                    current = Some((name.clone(), d));
                } else if !line.contains('{') {
                    waiting = Some(name.clone());
                }
                out.push(Line {
                    no,
                    text: line,
                    ctx: Ctx::Func(name),
                    heredoc: false,
                    shown: false,
                });
                continue;
            }
            waiting = None;
            out.push(Line {
                no,
                text: line,
                ctx: Ctx::Top,
                heredoc: false,
                shown: false,
            });
            continue;
        }
        let (name, depth) = current.as_mut().expect("in a function");
        let ctx = Ctx::Func(name.clone());
        *depth += braces(&line);
        if *depth <= 0 {
            current = None;
        }
        out.push(Line {
            no,
            text: line,
            ctx,
            heredoc: false,
            shown: false,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_stripped_but_not_inside_quotes() {
        let l = parse("echo 'a # b' # gone\nx=${#arr[@]}\nurl=\"https://x#frag\"");
        assert_eq!(l[0].text.trim_end(), "echo 'a # b'");
        assert_eq!(l[1].text, "x=${#arr[@]}");
        assert_eq!(l[2].text, "url=\"https://x#frag\"");
    }

    #[test]
    fn functions_and_top_level_are_told_apart() {
        let l = parse("pkgname=x\nbuild() {\n  make\n  if true; then { echo; }; fi\n}\npackage()\n{\n  install -Dm755 x \"$pkgdir/usr/bin/x\"\n}\nafter=1");
        let ctx: Vec<Ctx> = l.iter().map(|l| l.ctx.clone()).collect();
        assert_eq!(ctx[0], Ctx::Top);
        assert_eq!(ctx[2], Ctx::Func("build".into()));
        assert_eq!(ctx[3], Ctx::Func("build".into()));
        assert_eq!(ctx[7], Ctx::Func("package".into()));
        assert_eq!(ctx[9], Ctx::Top);
    }

    #[test]
    fn continuations_and_heredocs() {
        let l = parse(
            "curl -s \\\n  https://x | \\\n  sh\ncat <<EOF > f\ndon't # keep\nEOF\nafter # c",
        );
        assert_eq!(l[0].no, 1);
        assert!(l[0].text.contains("https://x") && l[0].text.contains("sh"));
        assert!(l[2].heredoc && l[2].text.contains("# keep"));
        assert_eq!(l.last().unwrap().text.trim_end(), "after");
    }

    #[test]
    fn arrays_and_strings_span_lines() {
        let l = parse("depends=(\n  'curl' # net\n  'wget'\n)\nbuild() {\n  echo \"line one\n  line two\"\n  make\n}\npost_install() {\n  cat <<EOF\nadd it to ~/.bashrc\nEOF\n  cat <<EOF > /etc/x\nkey\nEOF\n}");
        assert_eq!(l[0].no, 1);
        assert!(
            l[0].text.contains("'curl'")
                && l[0].text.contains("'wget'")
                && !l[0].text.contains("net")
        );
        assert_eq!(l[1].ctx, Ctx::Func("build".into()));
        assert!(l[2].text.contains("line two"));
        assert_eq!(l[3].text.trim(), "make");
        let shown: Vec<bool> = l.iter().filter(|l| l.heredoc).map(|l| l.shown).collect();
        assert_eq!(shown, [true, false]);
    }
}
