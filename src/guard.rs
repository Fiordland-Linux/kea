use crate::aur::{self, Pkg};
use crate::{assess, gate, now, render, trust::Meta, Report, Verdict};
use crate::{fsx, sys, ui};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MAX_PKGS: usize = 600;

pub fn dep_name(d: &str) -> &str {
    d.split(['<', '>', '=', ':']).next().unwrap_or(d).trim()
}

pub fn valid_dep(d: &str) -> bool {
    let name = dep_name(d);
    let mut b = name.bytes();
    let first = b
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"@._+".contains(&c));
    first
        && name.len() <= 255
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"@._+-".contains(&c))
        && d.len() <= 512
        && d.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"@._+-<>=:~".contains(&c))
}

fn missing(deps: &[String]) -> Vec<String> {
    if deps.is_empty() {
        return vec![];
    }
    let mut args = vec!["-T".to_string(), "--".to_string()];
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
    let (order, info, _) = resolve_checked(names);
    (order, info)
}

pub fn resolve_checked(names: &[String]) -> (Vec<String>, HashMap<String, Pkg>, bool) {
    let mut cut = false;
    let mut order: Vec<String> = Vec::new();
    let mut info: HashMap<String, Pkg> = HashMap::new();
    let mut level: Vec<String> = names.to_vec();
    while !level.is_empty() && order.len() < MAX_PKGS {
        let fresh: Vec<String> = std::mem::take(&mut level)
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
                cut = true;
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
                    if valid_dep(d) && !deps.contains(d) {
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
    if level
        .iter()
        .any(|n| aur::valid_name(n) && !order.contains(n))
    {
        cut = true;
    }
    (order, info, cut)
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
        last_modified: p.last_modified,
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

fn cleared(base: &str, head: &str, allow_clean: bool) -> bool {
    let Some(b) = record_path(base).and_then(|p| fsx::read_limited(&p, 256)) else {
        return false;
    };
    let b = String::from_utf8_lossy(b.trim_ascii()).into_owned();
    b == format!("ok {head}") || (allow_clean && b == format!("clean {VERSION} {head}"))
}

fn remember(base: &str, line: &str) {
    if let Some(p) = record_path(base) {
        let _ = fsx::write_atomic(&p, line.as_bytes());
    }
}

fn skipped(why: &str) {
    eprintln!(
        "{} {}",
        ui::bold("kea:"),
        ui::dim(&format!("kea didn't check this: {why}"))
    );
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
        .filter(|c| {
            !c.head
                .as_deref()
                .is_some_and(|h| cleared(&c.base, h, false))
        })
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
    let (order, info, cut) = resolve_checked(names);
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
    if cut {
        if let Some(c) = checked.first_mut() {
            crate::add_finding(
                &mut c.report,
                crate::rules::gap(
                    "partial",
                    "",
                    format!("has more than {MAX_PKGS} dependencies, so kea only checked the first {MAX_PKGS}"),
                ),
            );
        }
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

fn carch() -> String {
    std::env::var("KEA_CARCH")
        .ok()
        .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or_else(|| std::env::consts::ARCH.to_string())
}

fn deep_into(report: &mut Report, dir: &Path, name: &str, srcdest: &Path) {
    if report.verdict == Verdict::Block || !crate::config::deep() || !srcdest.is_dir() {
        return;
    }
    let d = crate::sources::check(dir, name, &carch(), srcdest);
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

const BUILD_DIRS: &[&str] = &[
    ".cache/Shelly",
    ".cache/paru/clone",
    ".cache/yay",
    ".cache/pikaur/aur_repos",
    ".cache/trizen",
    ".cache/aurutils/sync",
    ".cache/kea/builds",
];

fn origin_base(dir: &Path) -> Option<String> {
    let o = sys::output(
        "git",
        [
            "-C",
            &dir.to_string_lossy(),
            "config",
            "--get",
            "remote.origin.url",
        ],
    )?;
    aur_base(&o)
}

fn local_build(base: &str) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    BUILD_DIRS
        .iter()
        .map(|d| home.join(d).join(base))
        .find(|d| d.join(".git").is_dir() && origin_base(d).as_deref() == Some(base))
}

pub fn alpm_check(names: &[String]) -> Result<()> {
    if names.is_empty() || !crate::config::enabled() {
        return Ok(());
    }
    if sys::euid() == 0 {
        skipped("it's running as root, and kea only checks as a normal user");
        return Ok(());
    }
    let info = aur::info_many(names).unwrap_or_default();
    let mut seen: Vec<String> = Vec::new();
    let mut checked: Vec<Checked> = Vec::new();
    for n in names.iter().filter(|n| aur::valid_name(n)) {
        let pkg = info.get(n);
        let base = pkg
            .and_then(|p| p.package_base.clone())
            .unwrap_or_else(|| n.clone());
        if seen.contains(&base) || !aur::valid_name(&base) {
            continue;
        }
        seen.push(base.clone());
        let local = local_build(&base);
        if pkg.is_none() && local.is_none() {
            continue;
        }
        let (dir, head) = match &local {
            Some(d) => (d.clone(), clean_head(d)),
            None => {
                let d = fsx::private_dir(&fsx::cache_sub("builds")?.join(&base))?;
                if let Err(e) = aur::fetch(&base, &d) {
                    bail!("kea couldn't download the build files for {n} to check them ({e})");
                }
                let h = clean_head(&d);
                (d, h)
            }
        };
        let calm = !crate::sources::volatile(&dir, &carch());
        if head.as_deref().is_some_and(|h| cleared(&base, h, calm)) {
            continue;
        }
        let meta = pkg.map(meta_of);
        let mut report = assess(&dir, n, meta.as_ref(), now());
        deep_into(&mut report, &dir, n, &dir);
        checked.push(Checked { report, base, head });
    }
    decide(checked, "nothing was installed", true)
}

fn sync_names() -> Option<std::collections::HashSet<String>> {
    let out = sys::output("pacman", ["-Slq"])?;
    Some(out.lines().map(|l| l.trim().to_string()).collect())
}

fn uid_name(uid: u32) -> Option<String> {
    let name = sys::output("id", ["-nu", &uid.to_string()])?
        .trim()
        .to_string();
    (!name.is_empty() && aur::valid_name(&name)).then_some(name)
}

fn env_uid(key: &str) -> Option<u32> {
    std::env::var(key)
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|u| *u != 0)
}

fn seat_uid() -> Option<u32> {
    let out = sys::output("loginctl", ["list-sessions", "--no-legend"])?;
    let mut uids: Vec<u32> = out
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.get(3).is_some_and(|s| s.starts_with("seat"))).then(|| f.get(1)?.parse().ok())?
        })
        .filter(|u| *u != 0)
        .collect();
    uids.dedup();
    (uids.len() == 1).then(|| uids[0])
}

pub fn installing_uid() -> Option<u32> {
    env_uid("SUDO_UID")
        .or_else(|| env_uid("PKEXEC_UID"))
        .or_else(|| {
            let u = std::env::var("DOAS_USER").ok()?;
            sys::output("id", ["-u", u.trim()])?
                .trim()
                .parse()
                .ok()
                .filter(|u| *u != 0)
        })
        .or_else(seat_uid)
}

const PASS_ENV: &[&str] = &[
    "KEA_DEEP",
    "KEA_DEEP_SECS",
    "KEA_DOWNLOAD_SECS",
    "KEA_MAX_DOWNLOAD_MIB",
    "KEA_CARCH",
    "LANG",
    "NO_COLOR",
];

pub fn alpm_hook(targets: &[String]) -> Result<()> {
    if !crate::config::enabled() {
        return Ok(());
    }
    if sys::euid() != 0 {
        return alpm_check(targets);
    }
    let Some(sync) = sync_names() else {
        skipped("pacman's package list couldn't be read");
        return Ok(());
    };
    let foreign: Vec<String> = targets
        .iter()
        .filter(|t| aur::valid_name(t) && !sync.contains(*t))
        .cloned()
        .collect();
    if foreign.is_empty() {
        return Ok(());
    }
    let Some((uid, user)) = installing_uid().and_then(|u| Some((u, uid_name(u)?))) else {
        eprintln!(
            "{} {}",
            ui::bold("kea:"),
            ui::dim("couldn't tell who is installing, so the AUR packages here weren't checked")
        );
        return Ok(());
    };
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok();
    let mut cmd = if let Some(t) = tty {
        let mut c = sys::command("runuser");
        c.args(["-u", &user, "--", "/usr/bin/env", "-i"]);
        c.arg(format!("HOME={}", home_of(&user)?));
        c.args([format!("USER={user}"), format!("LOGNAME={user}")]);
        c.arg("PATH=/usr/local/bin:/usr/bin");
        c.arg(format!("XDG_RUNTIME_DIR=/run/user/{uid}"));
        for k in PASS_ENV {
            if let Ok(v) = std::env::var(k) {
                c.arg(format!("{k}={v}"));
            }
        }
        c.arg("/usr/bin/kea");
        c.stdin(t);
        c
    } else {
        let mut c = sys::command("systemd-run");
        c.args(["--quiet", "--user", "--wait", "--pipe", "--collect"]);
        c.arg(format!("--machine={user}@.host"));
        for k in PASS_ENV {
            if let Ok(v) = std::env::var(k) {
                c.arg(format!("--setenv={k}={v}"));
            }
        }
        c.arg("/usr/bin/kea");
        c.stdin(std::process::Stdio::null());
        c
    };
    cmd.arg("--alpm-check").arg("--").args(&foreign);
    let ok = cmd.status().is_ok_and(|s| s.success());
    if !ok {
        bail!("kea: nothing was installed");
    }
    Ok(())
}

fn home_of(user: &str) -> Result<String> {
    let line = sys::output("getent", ["passwd", user]).unwrap_or_default();
    let home = line.trim().split(':').nth(5).unwrap_or("").to_string();
    if home.is_empty() || !home.starts_with('/') {
        bail!("kea couldn't find the home folder of {user}");
    }
    Ok(home)
}

pub fn makepkg_hook(dir: &Path) -> Result<()> {
    if !crate::config::enabled() {
        return Ok(());
    }
    if sys::euid() == 0 {
        skipped("makepkg is running as root, and kea only checks as a normal user");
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
        if !dir.join(".git").exists() {
            skipped("this folder isn't a git clone, so kea can't tell if it came from the AUR");
        }
        return Ok(());
    };
    let Some(base) = aur_base(&origin) else {
        return Ok(());
    };
    let head = clean_head(dir);
    let calm = !crate::sources::volatile(dir, &carch());
    if head.as_deref().is_some_and(|h| cleared(&base, h, calm)) {
        return Ok(());
    }
    intro();
    let name = srcinfo_name(dir).unwrap_or_else(|| base.clone());
    let info = aur::info_many(std::slice::from_ref(&name)).unwrap_or_default();
    let meta = info.get(&name).map(meta_of);
    let mut report = assess(dir, &name, meta.as_ref(), now());
    let srcdest = std::env::var_os("KEA_SRCDEST")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.to_path_buf());
    deep_into(&mut report, dir, &name, &srcdest);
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
        let mut r = assess(d, &name, None, now());
        deep_into(&mut r, d, &name, d);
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
    fn dependency_names_are_checked() {
        for d in [
            "python>=3.11",
            "lib32-foo+bar",
            "foo=1:2.0-1",
            "_x",
            "a.b@c",
        ] {
            assert!(valid_dep(d), "{d}");
        }
        for d in [
            "--version",
            "-S",
            "",
            "Foo",
            "a b",
            "a;b",
            "$(x)",
            "x\n-y",
            "a/b",
        ] {
            assert!(!valid_dep(d), "{d}");
        }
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
