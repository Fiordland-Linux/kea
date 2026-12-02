use crate::aur::{self, Pkg};
use crate::{assess, gate, now, render, trust::Meta, Report, Verdict};
use crate::{fsx, sys, ui};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MAX_PKGS: usize = 60;

pub fn dep_name(d: &str) -> &str {
    d.split(['<', '>', '=', ':']).next().unwrap_or(d).trim()
}

fn missing(deps: &[String]) -> Vec<String> {
    if deps.is_empty() {
        return vec![];
    }
    let mut args = vec!["-T".to_string()];
    args.extend(deps.iter().cloned());
    match sys::output_any("pacman", &args) {
        Some((true, _)) => vec![],
        Some((false, out)) => out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        None => deps.to_vec(),
    }
}

fn in_repos(dep: &str) -> bool {
    sys::succeeds("pacman", ["-Sp", "--print-format", "%n", "--", dep])
}

pub fn resolve(names: &[String]) -> (Vec<String>, HashMap<String, Pkg>) {
    let mut order: Vec<String> = Vec::new();
    let mut info: HashMap<String, Pkg> = HashMap::new();
    let mut level: Vec<String> = names.to_vec();
    while !level.is_empty() && order.len() < MAX_PKGS {
        let fresh: Vec<String> = level
            .into_iter()
            .filter(|n| aur::valid_name(n) && !order.contains(n))
            .collect();
        if fresh.is_empty() {
            break;
        }
        let found = aur::info_many(&fresh).unwrap_or_default();
        let mut deps: Vec<String> = Vec::new();
        for n in &fresh {
            if order.len() >= MAX_PKGS {
                break;
            }
            order.push(n.clone());
            if let Some(p) = found.get(n) {
                for d in p
                    .depends
                    .iter()
                    .chain(p.make_depends.iter())
                    .chain(p.check_depends.iter())
                    .flatten()
                {
                    if !deps.contains(d) {
                        deps.push(d.clone());
                    }
                }
                info.insert(n.clone(), p.clone());
            }
        }
        let mut next = Vec::new();
        for d in missing(&deps) {
            let name = dep_name(&d).to_string();
            if !order.contains(&name) && !next.contains(&name) && !in_repos(&d) {
                next.push(name);
            }
        }
        level = next;
    }
    (order, info)
}

fn meta_of(p: &Pkg) -> Meta {
    Meta {
        name: p.name.clone(),
        maintainer: p.maintainer.clone(),
        submitter: p.submitter.clone(),
        first_submitted: p.first_submitted,
        votes: p.num_votes,
        popularity: p.popularity,
        url: p.url.clone(),
    }
}

fn head(dir: &Path) -> Option<String> {
    let out = sys::output("git", ["-C", &dir.to_string_lossy(), "rev-parse", "HEAD"])?;
    let h = out.trim().to_string();
    (matches!(h.len(), 40 | 64) && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn record_path(base: &str) -> Option<PathBuf> {
    fsx::cache_sub("ok").ok().map(|d| d.join(base))
}

fn cleared(base: &str, head: &str) -> bool {
    let Some(b) = record_path(base).and_then(|p| fsx::read_limited(&p, 256)) else {
        return false;
    };
    let b = String::from_utf8_lossy(b.trim_ascii()).into_owned();
    b == format!("ok {head}") || b == format!("clean {VERSION} {head}")
}

fn remember(base: &str, line: &str) {
    if let Some(p) = record_path(base) {
        let _ = fsx::write_atomic(&p, line.as_bytes());
    }
}

fn intro() {
    let Ok(dir) = fsx::cache_root() else {
        return;
    };
    let mark = dir.join(".intro");
    if mark.exists() {
        return;
    }
    eprintln!(
        "{} {}",
        ui::bold("kea:"),
        ui::dim("kea now checks AUR packages for malware before they're built. It stays quiet unless something looks off (kea --help).")
    );
    let _ = fsx::write_atomic(&mark, b"1");
}

struct Checked {
    report: Report,
    base: String,
    head: Option<String>,
}

fn clean_head(dir: &Path) -> Option<String> {
    let d = dir.to_string_lossy();
    let dirty = sys::output(
        "git",
        ["-C", &d, "status", "--porcelain", "--untracked-files=no"],
    )?;
    if !dirty.trim().is_empty() {
        return None;
    }
    head(dir)
}

pub fn check_one(name: &str, pkg: Option<&Pkg>) -> Result<(Report, String, Option<String>)> {
    let base = pkg
        .and_then(|p| p.package_base.clone())
        .unwrap_or_else(|| name.to_string());
    if !aur::valid_name(&base) {
        bail!("invalid AUR package base: {}", ui::clean(&base));
    }
    let dir = fsx::private_dir(&fsx::cache_sub("builds")?.join(&base))?;
    if let Err(e) = aur::fetch(&base, &dir) {
        bail!("kea couldn't download the build files for {name} to check them ({e})");
    }
    let meta = pkg.map(meta_of);
    let report = assess(&dir, name, meta.as_ref(), now());
    let h = clean_head(&dir);
    Ok((report, base, h))
}

fn decide(checked: Vec<Checked>, stopped: &str, full: bool) -> Result<()> {
    for c in checked.iter().filter(|_| full) {
        if let (Verdict::Clean, Some(h)) = (c.report.verdict, &c.head) {
            remember(&c.base, &format!("clean {VERSION} {h}"));
        }
    }
    if let Some(b) = checked.iter().find(|c| c.report.verdict == Verdict::Block) {
        eprint!("{}", render(&b.report, false));
        bail!(
            "kea stopped this: {} matches known AUR malware",
            ui::clean(&b.report.name)
        );
    }
    let pending: Vec<&Checked> = checked
        .iter()
        .filter(|c| c.report.verdict == Verdict::Warn)
        .filter(|c| !c.head.as_deref().is_some_and(|h| cleared(&c.base, h)))
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    eprintln!();
    for c in &pending {
        eprint!("{}", render(&c.report, false));
    }
    eprintln!(
        "\n   {}",
        ui::dim("kea checks AUR build files for common attack tricks. It can be wrong, so look at the files if you're unsure.")
    );
    if !gate::password_ok() {
        bail!("kea: {stopped}");
    }
    for c in &pending {
        if let Some(h) = &c.head {
            remember(&c.base, &format!("ok {h}"));
        }
    }
    Ok(())
}

pub fn guard(names: &[String]) -> Result<()> {
    if names.is_empty() || !crate::config::enabled() {
        return Ok(());
    }
    intro();
    let (order, info) = resolve(names);
    let mut seen_bases: Vec<String> = Vec::new();
    let mut checked: Vec<Checked> = Vec::new();
    for n in &order {
        let pkg = info.get(n);
        if pkg.is_none() && !names.contains(n) {
            continue;
        }
        let base = pkg
            .and_then(|p| p.package_base.clone())
            .unwrap_or_else(|| n.clone());
        if seen_bases.contains(&base) {
            continue;
        }
        seen_bases.push(base);
        let (report, base, head) = check_one(n, pkg)?;
        checked.push(Checked { report, base, head });
    }
    decide(checked, "nothing was installed", false)
}

pub fn aur_base(origin: &str) -> Option<String> {
    let o = origin.trim();
    let rest = [
        "https://aur.archlinux.org/",
        "ssh://aur@aur.archlinux.org/",
        "aur@aur.archlinux.org:",
    ]
    .iter()
    .find_map(|p| o.strip_prefix(p))?;
    let name = rest.trim_end_matches('/');
    let name = name.strip_suffix(".git").unwrap_or(name);
    aur::valid_name(name).then(|| name.to_string())
}

fn srcinfo_name(dir: &Path) -> Option<String> {
    let b = fsx::read_limited(&dir.join(".SRCINFO"), 1 << 20)?;
    String::from_utf8_lossy(&b).lines().find_map(|l| {
        let v = l
            .trim()
            .strip_prefix("pkgname")?
            .trim_start()
            .strip_prefix('=')?;
        let v = v.trim();
        aur::valid_name(v).then(|| v.to_string())
    })
}

pub fn makepkg_hook(dir: &Path) -> Result<()> {
    if !crate::config::enabled() || sys::euid() == 0 {
        return Ok(());
    }
    let Some(origin) = sys::output(
        "git",
        [
            "-C",
            &dir.to_string_lossy(),
            "config",
            "--get",
            "remote.origin.url",
        ],
    ) else {
        return Ok(());
    };
    let Some(base) = aur_base(&origin) else {
        return Ok(());
    };
    let head = clean_head(dir);
    if head.as_deref().is_some_and(|h| cleared(&base, h)) {
        return Ok(());
    }
    intro();
    let name = srcinfo_name(dir).unwrap_or_else(|| base.clone());
    let info = aur::info_many(std::slice::from_ref(&name)).unwrap_or_default();
    let meta = info.get(&name).map(meta_of);
    let mut report = assess(dir, &name, meta.as_ref(), now());
    if report.verdict != Verdict::Block && crate::config::deep() {
        let carch = std::env::var("KEA_CARCH")
            .ok()
            .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let srcdest = std::env::var_os("KEA_SRCDEST")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.to_path_buf());
        if srcdest.is_dir() {
            let d = crate::sources::check(dir, &name, &carch, &srcdest);
            report.findings.extend(d.findings);
            for i in d.iocs {
                if !report.iocs.contains(&i) {
                    report.iocs.push(i);
                }
            }
            report.verdict = crate::judge(
                &report.findings,
                &report.trust,
                &report.iocs,
                report.bad_name,
            );
        }
    }
    decide(
        vec![Checked { report, base, head }],
        "the build was stopped",
        true,
    )
}

pub fn scan_cmd(names: &[String], dir: Option<&Path>, all: bool) -> Result<()> {
    let mut worst = Verdict::Clean;
    if let Some(d) = dir {
        let name = names
            .first()
            .cloned()
            .or_else(|| d.file_name().map(|f| f.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let r = assess(d, &name, None, now());
        print!("{}", render(&r, all));
        worst = r.verdict;
    } else {
        let info = aur::info_many(names).unwrap_or_default();
        for n in names {
            let (r, _, _) = check_one(n, info.get(n))?;
            print!("{}", render(&r, all));
            worst = worst.max(r.verdict);
        }
    }
    if worst != Verdict::Clean {
        std::process::exit(if worst == Verdict::Block { 3 } else { 2 });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_names() {
        assert_eq!(dep_name("python>=3.11"), "python");
        assert_eq!(dep_name("foo=1:2.0-1"), "foo");
        assert_eq!(dep_name("bar"), "bar");
        assert_eq!(dep_name("baz<2"), "baz");
    }

    #[test]
    fn only_aur_origins_count() {
        assert_eq!(
            aur_base("https://aur.archlinux.org/paru.git\n").as_deref(),
            Some("paru")
        );
        assert_eq!(
            aur_base("https://aur.archlinux.org/paru").as_deref(),
            Some("paru")
        );
        assert_eq!(
            aur_base("ssh://aur@aur.archlinux.org/foo-bin.git").as_deref(),
            Some("foo-bin")
        );
        assert_eq!(aur_base("https://github.com/x/paru.git"), None);
        assert_eq!(
            aur_base("https://aur.archlinux.org.evil.example/paru.git"),
            None
        );
        assert_eq!(aur_base("https://aur.archlinux.org/../etc.git"), None);
    }
}
