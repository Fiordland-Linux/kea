#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub name: String,
    pub maintainer: Option<String>,
    pub submitter: Option<String>,
    pub first_submitted: Option<i64>,
    pub votes: Option<i64>,
    pub popularity: f64,
    pub url: Option<String>,
    pub last_modified: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Trust {
    pub new: bool,
    pub brand_new: bool,
    pub unknown: bool,
    pub shady_name: bool,
    pub source_mismatch: bool,
    pub bad_user: bool,
    pub notes: Vec<String>,
}

const SHADY: &[&str] = &[
    "patch",
    "patched",
    "fix",
    "fixed",
    "cracked",
    "crack",
    "premium",
    "unlocked",
    "keygen",
    "hack",
    "hacked",
    "pro-free",
    "activator",
    "nulled",
    "fullversion",
    "full-version",
    "modded",
];

pub fn shady_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() < 2 {
        return false;
    }
    let tail = parts[1..]
        .iter()
        .filter(|p| !matches!(**p, "bin" | "git" | "appimage"));
    let mut tail = tail.peekable();
    if tail.peek().is_none() {
        return false;
    }
    let tail: Vec<&&str> = tail.collect();
    tail.iter().any(|p| SHADY.contains(*p))
}

fn github_owner(s: &str) -> Option<String> {
    let i = s.find("github.com/")? + "github.com/".len();
    let owner: String = s[i..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    (!owner.is_empty()).then(|| owner.to_ascii_lowercase())
}

fn pkgbuild_url(pkgbuild: &str) -> Option<String> {
    pkgbuild.lines().find_map(|l| {
        let v = l.trim_start().strip_prefix("url=")?;
        Some(v.trim().trim_matches(['"', '\'']).to_string())
    })
}

pub fn source_owners(pkgbuild: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_src = false;
    for line in pkgbuild.lines() {
        let t = line.trim_start();
        if t.starts_with("source") && t.contains("=(") {
            in_src = true;
        }
        if in_src {
            for part in t.split("github.com/").skip(1) {
                if let Some(o) = github_owner(&format!("github.com/{part}")) {
                    if !out.contains(&o) {
                        out.push(o);
                    }
                }
            }
            if t.contains(')') {
                in_src = false;
            }
        }
    }
    out
}

pub fn assess(meta: Option<&Meta>, pkgbuild: &str, now: i64) -> Trust {
    let mut t = Trust::default();
    let Some(m) = meta else {
        t.unknown = true;
        t.notes
            .push("isn't on the AUR's package list, so nothing is known about who made it".into());
        return t;
    };
    t.shady_name = shady_name(&m.name);
    if t.shady_name {
        t.notes.push(format!(
            "its name ({}) looks like a \"patched\" or \"cracked\" copy of another app",
            m.name
        ));
    }
    if let Some(first) = m.first_submitted {
        let days = (now - first) / 86400;
        if days < 3 {
            t.brand_new = true;
            t.new = true;
            t.notes
                .push("was put on the AUR less than 3 days ago".into());
        } else if days < 14 {
            t.new = true;
            t.notes.push(format!("was put on the AUR {days} days ago"));
        }
    }
    if m.votes.unwrap_or(0) == 0 && m.popularity < 0.0001 {
        t.notes
            .push("has no votes and nobody seems to use it".into());
        if !t.new {
            t.new = m.first_submitted.is_none();
        }
    }
    if let (Some(first), Some(last)) = (m.first_submitted, m.last_modified) {
        let age = (now - first) / 86400;
        let since = (now - last) / 86400;
        if age >= 90 && (0..3).contains(&since) {
            let swapped =
                m.maintainer.is_some() && m.submitter.is_some() && m.maintainer != m.submitter;
            t.notes.push(format!(
                "is {age} days old but got a new version {} ago{}",
                if since == 0 {
                    "less than a day".to_string()
                } else {
                    format!("{since} days")
                },
                if swapped {
                    ", and it's now kept by someone other than the person who first uploaded it"
                } else {
                    ", so look at what changed"
                }
            ));
        }
    }
    for u in [&m.maintainer, &m.submitter].into_iter().flatten() {
        if super::iocs::bad_user(u) {
            t.bad_user = true;
            t.notes.push(format!(
                "comes from {u}, an account known for uploading malware"
            ));
        }
    }
    let own_url = pkgbuild_url(pkgbuild);
    let home = m.url.clone().or_else(|| own_url.clone());
    let home = home.as_deref().and_then(github_owner);
    let expanded = match &own_url {
        Some(u) => pkgbuild.replace("${url}", u).replace("$url", u),
        None => pkgbuild.to_string(),
    };
    let owners = source_owners(&expanded);
    if let Some(home) = home {
        let others: Vec<&String> = owners.iter().filter(|o| **o != home).collect();
        if !others.is_empty() && !owners.contains(&home) {
            t.source_mismatch = true;
            t.notes.push(format!(
                "says its home is github.com/{home} but downloads from github.com/{}",
                others[0]
            ));
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shady_names() {
        for n in [
            "firefox-patch-bin",
            "librewolf-fix-bin",
            "zen-browser-patched-bin",
            "minecraft-cracked",
            "spotify-premium",
        ] {
            assert!(shady_name(n), "{n}");
        }
        for n in [
            "firefox",
            "patch",
            "fix-bin",
            "ttf-fixedsys",
            "python-fixtures",
            "free-git",
            "flexbv5-free-bin",
            "patchelf-git",
            "hotfix",
        ] {
            assert!(!shady_name(n), "{n}");
        }
    }

    #[test]
    fn chaos_rat_shape() {
        let m = Meta {
            name: "firefox-patch-bin".into(),
            maintainer: Some("someone".into()),
            first_submitted: Some(1000),
            votes: Some(0),
            url: Some("https://github.com/mozilla/gecko-dev".into()),
            ..Default::default()
        };
        let pb = "source=(\"git+https://github.com/someone/zenbrowser-patch.git\"\n \"https://ftp.mozilla.org/x.tar.bz2\")";
        let t = assess(Some(&m), pb, 1000 + 86400);
        assert!(t.shady_name && t.brand_new && t.source_mismatch);
    }

    #[test]
    fn new_version_on_old_package_is_noted() {
        let m = Meta {
            name: "foo-bin".into(),
            maintainer: Some("b".into()),
            submitter: Some("a".into()),
            first_submitted: Some(0),
            votes: Some(50),
            popularity: 1.0,
            last_modified: Some(400 * 86400 - 3600),
            ..Default::default()
        };
        let t = assess(Some(&m), "", 400 * 86400);
        assert!(
            t.notes.iter().any(|n| n.contains("someone other")),
            "{:?}",
            t.notes
        );
        let quiet = Meta {
            last_modified: Some(300 * 86400),
            ..m
        };
        assert!(assess(Some(&quiet), "", 400 * 86400).notes.is_empty());
    }

    #[test]
    fn same_owner_is_fine() {
        let m = Meta {
            name: "foo-bin".into(),
            first_submitted: Some(0),
            votes: Some(50),
            popularity: 1.0,
            url: Some("https://github.com/Foo/foo".into()),
            ..Default::default()
        };
        let t = assess(
            Some(&m),
            "source=(https://github.com/foo/foo/releases/download/v1/foo)",
            400 * 86400,
        );
        assert_eq!(t, Trust::default());
    }

    #[test]
    fn url_variable_counts_as_home() {
        let m = Meta {
            name: "nitid".into(),
            first_submitted: Some(0),
            url: Some("https://github.com/GearHead87/Nitid".into()),
            ..Default::default()
        };
        let pb = "url='https://github.com/GearHead87/Nitid'\nsource=(\"$url/archive/v1.tar.gz\"\n \"https://github.com/ocornut/imgui/archive/v1.tar.gz\")";
        assert!(!assess(Some(&m), pb, 86400).source_mismatch);
    }
}
