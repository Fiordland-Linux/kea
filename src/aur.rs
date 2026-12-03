use crate::{fsx, sys, ui};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

const RPC: &str = "https://aur.archlinux.org/rpc/v5";
const AUR_GIT: &str = "https://aur.archlinux.org";
const MAX_BODY: u64 = 16 << 20;
const MAX_CACHE: u64 = 16 << 20;
const INFO_TTL: Duration = Duration::from_secs(120);
const INFO_CHUNK: usize = 150;

#[derive(Deserialize, Serialize, Default)]
struct Resp {
    #[serde(default)]
    results: Vec<Pkg>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct Pkg {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub popularity: f64,
    #[serde(default)]
    pub make_depends: Option<Vec<String>>,
    #[serde(default)]
    pub depends: Option<Vec<String>>,
    #[serde(default)]
    pub check_depends: Option<Vec<String>>,
    #[serde(default)]
    pub package_base: Option<String>,
    #[serde(default)]
    pub maintainer: Option<String>,
    #[serde(default)]
    pub submitter: Option<String>,
    #[serde(default)]
    pub first_submitted: Option<i64>,
    #[serde(default)]
    pub num_votes: Option<i64>,
    #[serde(default, rename = "URL")]
    pub url: Option<String>,
    #[serde(default)]
    pub last_modified: Option<i64>,
    #[serde(default)]
    pub out_of_date: Option<i64>,
}

#[derive(Deserialize, Serialize)]
struct InfoEntry {
    pkg: Option<Pkg>,
}

pub fn valid_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.len() <= 255
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".+_-@".contains(&c))
}

fn agent() -> &'static ureq::Agent {
    static A: OnceLock<ureq::Agent> = OnceLock::new();
    A.get_or_init(|| {
        ureq::AgentBuilder::new()
            .https_only(true)
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirects(2)
            .user_agent(concat!("kea/", env!("CARGO_PKG_VERSION")))
            .build()
    })
}

fn parse_resp(bytes: &[u8]) -> Option<Resp> {
    let r: Resp = serde_json::from_slice(bytes).ok()?;
    r.error.is_none().then_some(r)
}

fn read_body<R: Read>(r: R, max: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    r.take(max + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

fn get(url: &str, query: &[(&str, &str)]) -> Option<Resp> {
    let mut req = agent().get(url);
    for (k, v) in query {
        req = req.query(k, v);
    }
    let resp = req.call().ok()?;
    parse_resp(&read_body(resp.into_reader(), MAX_BODY)?)
}

fn info_cached(dir: Option<&Path>, name: &str) -> Option<Option<Pkg>> {
    let p = dir?.join(format!("{name}.json"));
    if !fsx::fresh(&p, INFO_TTL) {
        return None;
    }
    let e: InfoEntry = serde_json::from_slice(&fsx::read_limited(&p, MAX_CACHE)?).ok()?;
    match e.pkg {
        Some(pkg) if pkg.name != name => None,
        other => Some(other),
    }
}

fn info_store(dir: Option<&Path>, name: &str, pkg: Option<&Pkg>) {
    let Some(dir) = dir else {
        return;
    };
    let entry = InfoEntry { pkg: pkg.cloned() };
    if let Ok(b) = serde_json::to_vec(&entry) {
        let _ = fsx::write_atomic(&dir.join(format!("{name}.json")), &b);
    }
}

pub fn info_many(names: &[String]) -> Option<HashMap<String, Pkg>> {
    let dir = fsx::cache_sub("aur-info").ok();
    let mut found = HashMap::new();
    let mut todo: Vec<&String> = vec![];
    for n in names.iter().filter(|n| valid_name(n)) {
        if found.contains_key(n) || todo.contains(&n) {
            continue;
        }
        match info_cached(dir.as_deref(), n) {
            Some(Some(p)) => {
                found.insert(n.clone(), p);
            }
            Some(None) => {}
            None => todo.push(n),
        }
    }
    let mut ok = true;
    for chunk in todo.chunks(INFO_CHUNK) {
        let q: Vec<(&str, &str)> = chunk.iter().map(|n| ("arg[]", n.as_str())).collect();
        let Some(resp) = get(&format!("{RPC}/info"), &q) else {
            ok = false;
            continue;
        };
        for n in chunk {
            let pkg = resp.results.iter().find(|p| &&p.name == n);
            info_store(dir.as_deref(), n, pkg);
            if let Some(p) = pkg {
                found.insert(p.name.clone(), p.clone());
            }
        }
    }
    ok.then_some(found)
}

pub fn clone_url(name: &str) -> String {
    format!("{AUR_GIT}/{name}.git")
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let mut full = vec!["-C".to_string(), dir.to_string_lossy().into_owned()];
    full.extend(args.iter().map(|a| a.to_string()));
    sys::output("git", &full)
}

pub fn fetch(name: &str, dir: &Path) -> Result<()> {
    let url = clone_url(name);
    if dir.join(".git").is_dir() {
        let origin = git(dir, &["config", "--get", "remote.origin.url"]).unwrap_or_default();
        if origin.trim() == url {
            return sys::run(
                "git",
                ["-C", &dir.to_string_lossy(), "pull", "--ff-only", "-q"],
                None,
            );
        }
        ui::warn(&format!(
            "the cached clone of {name} doesn't point at {url}, cloning it again"
        ));
    }
    std::fs::remove_dir_all(dir).with_context(|| format!("couldn't clear {}", dir.display()))?;
    fsx::private_dir(dir)?;
    sys::run(
        "git",
        ["clone", "-q", "--", &url, &dir.to_string_lossy()],
        None,
    )?;
    let origin = git(dir, &["config", "--get", "remote.origin.url"]).unwrap_or_default();
    if origin.trim() != url {
        bail!("{name}: clone source mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        assert!(valid_name("paru-bin"));
        assert!(valid_name("lib32-foo+bar"));
        assert!(!valid_name("-rf"));
        assert!(!valid_name("../etc"));
        assert!(!valid_name("Foo"));
        assert!(!valid_name(""));
    }

    #[test]
    fn clone_url_is_pinned_to_aur_https() {
        assert_eq!(clone_url("paru"), "https://aur.archlinux.org/paru.git");
    }

    #[test]
    fn rpc_errors_are_rejected() {
        assert!(parse_resp(br#"{"error":"bad","results":[]}"#).is_none());
        let r = parse_resp(br#"{"results":[{"Name":"a","Version":"1","NumVotes":3}]}"#).unwrap();
        assert_eq!(r.results[0].num_votes, Some(3));
        let r =
            parse_resp(br#"{"results":[{"Name":"a","LastModified":5,"OutOfDate":7}]}"#).unwrap();
        assert_eq!(r.results[0].last_modified, Some(5));
        assert_eq!(r.results[0].out_of_date, Some(7));
    }
}
