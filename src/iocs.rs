use std::sync::OnceLock;

pub const BAD_NAMES: &[&str] = &[
    "librewolf-fix-bin",
    "firefox-patch-bin",
    "zen-browser-patched-bin",
    "google-chrome-stable",
    "chrome-bin",
    "minecraft-cracked",
    "ttf-ms-fonts-all",
    "ttf-all-ms-fonts",
    "vesktop-bin-patched",
];

pub const BAD_USERS: &[&str] = &["danikpapas", "xeactor"];

pub const BAD_TEXT: &[(&str, &str)] = &[
    (
        "github.com/danikpapas",
        "pulls code from the account behind the July 2025 AUR RAT packages",
    ),
    (
        "130.162.225.47",
        "talks to a server reported as the July 2025 AUR RAT's command server",
    ),
    (
        "ptpb.pw/~x",
        "uses the script from the 2018 acroread AUR attack",
    ),
    (
        "ptpb.pw/~u",
        "uses the script from the 2018 acroread AUR attack",
    ),
    (
        "systemd-initd",
        "uses the process name the July 2025 AUR RAT hid behind",
    ),
];

pub const BAD_SHA256: &[(&str, &str)] = &[];

#[derive(Default)]
pub struct Feed {
    pub names: Vec<&'static str>,
    pub users: Vec<&'static str>,
    pub text: Vec<(&'static str, &'static str)>,
    pub sha256: Vec<(&'static str, &'static str)>,
}

static FEED: OnceLock<Feed> = OnceLock::new();

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

pub fn parse_feed(json: &str) -> Feed {
    let mut f = Feed::default();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return f;
    };
    let strs = |k: &str| -> Vec<&'static str> {
        v.get(k)
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| s.len() >= 3 && s.len() <= 200)
                    .map(|s| leak(&s.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let pairs = |k: &str, min: usize| -> Vec<(&'static str, &'static str)> {
        v.get(k)
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| Some((x.get(0)?.as_str()?, x.get(1)?.as_str()?)))
                    .filter(|(n, w)| {
                        n.len() >= min && n.len() <= 200 && !w.is_empty() && w.len() <= 200
                    })
                    .map(|(n, w)| (leak(&n.to_ascii_lowercase()), leak(w)))
                    .collect()
            })
            .unwrap_or_default()
    };
    f.names = strs("names");
    f.users = strs("users");
    f.text = pairs("text", 8);
    f.sha256 = pairs("sha256", 64)
        .into_iter()
        .filter(|(h, _)| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    f
}

pub fn set_feed(f: Feed) {
    let _ = FEED.set(f);
}

fn feed() -> &'static Feed {
    FEED.get_or_init(Feed::default)
}

pub fn all_text() -> &'static [(&'static str, &'static str)] {
    static ALL: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    ALL.get_or_init(|| {
        BAD_TEXT
            .iter()
            .copied()
            .chain(feed().text.iter().copied())
            .collect()
    })
}

pub fn bad_hash(sum: &str) -> Option<&'static str> {
    let sum = sum.to_ascii_lowercase();
    BAD_SHA256
        .iter()
        .chain(feed().sha256.iter())
        .find(|(h, _)| *h == sum)
        .map(|(_, w)| *w)
}

pub fn bad_name(name: &str) -> bool {
    BAD_NAMES.contains(&name) || feed().names.iter().any(|n| n.eq_ignore_ascii_case(name))
}

pub fn bad_user(user: &str) -> bool {
    BAD_USERS
        .iter()
        .chain(feed().users.iter())
        .any(|u| u.eq_ignore_ascii_case(user))
}

pub fn bad_text(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    all_text()
        .iter()
        .filter(|(needle, _)| lower.contains(needle))
        .map(|(_, why)| *why)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_cases() {
        assert!(bad_name("firefox-patch-bin"));
        assert!(!bad_name("firefox"));
        assert!(bad_user("DanikPapas"));
        assert_eq!(
            bad_text("source=(git+https://GitHub.com/danikpapas/zenbrowser-patch.git)").len(),
            1
        );
        assert!(bad_text("source=(https://github.com/mozilla/x)").is_empty());
    }

    #[test]
    fn feed_parses_and_filters() {
        let f = parse_feed(
            r#"{"names":["evil-bin","x"],"users":["badguy"],"text":[["evil.example/payload","talks to a known bad server"],["ab","too short"]],"sha256":[["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","known bad file"],["nothex","x"]]}"#,
        );
        assert_eq!(f.names, vec!["evil-bin"]);
        assert_eq!(f.users, vec!["badguy"]);
        assert_eq!(f.text.len(), 1);
        assert_eq!(f.sha256.len(), 1);
        assert!(parse_feed("not json").text.is_empty());
    }
}
