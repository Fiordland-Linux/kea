use crate::deep::{self, Mode, Opts, Source};
use crate::rules::{self, Finding, Sev};
use crate::{fsx, iocs, ui};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BYTES: u64 = 3 << 30;

#[derive(Default, Debug)]
pub struct Deep {
    pub findings: Vec<Finding>,
    pub iocs: Vec<&'static str>,
    pub partial: bool,
    pub files: usize,
    pub modes: Vec<(String, Mode)>,
}

fn agent() -> &'static ureq::Agent {
    static A: OnceLock<ureq::Agent> = OnceLock::new();
    A.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .redirects(10)
            .user_agent(concat!("kea/", env!("CARGO_PKG_VERSION")))
            .build()
    })
}

fn budget() -> Duration {
    let secs = std::env::var("KEA_DEEP_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(8);
    Duration::from_secs(secs.clamp(1, 600))
}

fn tty() -> bool {
    std::io::stderr().is_terminal()
}

fn say(msg: &str) {
    if tty() {
        eprintln!("{} {}", ui::bold("kea:"), ui::dim(msg));
    }
}

enum Fail {
    Big,
    Other(String),
}

fn max_download() -> u64 {
    let mib = std::env::var("KEA_MAX_DOWNLOAD_MIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(512);
    mib.clamp(1, 1 << 20) << 20
}

fn download_budget() -> Duration {
    let secs = std::env::var("KEA_DOWNLOAD_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(600);
    Duration::from_secs(secs.clamp(10, 7200))
}

fn part_path(dest: &Path, file: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dest.with_file_name(format!(".{file}.{}.{nonce}.kea-part", std::process::id()))
}

fn download(src: &Source, dest: &Path, cap: u64, deadline: Instant) -> Result<(), Fail> {
    let part = part_path(dest, &src.file);
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Fail::Other("out of time".into()));
    }
    let resp = agent()
        .get(&src.url)
        .timeout(left)
        .call()
        .map_err(|e| Fail::Other(e.to_string()))?;
    let total: Option<u64> = resp.header("Content-Length").and_then(|v| v.parse().ok());
    if total.is_some_and(|t| t > cap) {
        return Err(Fail::Big);
    }
    let mut r = resp.into_reader();
    let res = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)
            .map_err(|e| Fail::Other(e.to_string()))?;
        let io = |e: io::Error| Fail::Other(e.to_string());
        let mut buf = vec![0u8; 1 << 16];
        let mut got: u64 = 0;
        let mut last = Instant::now();
        let show = tty();
        loop {
            let k = r.read(&mut buf).map_err(io)?;
            if k == 0 {
                break;
            }
            got += k as u64;
            if got > cap {
                return Err(Fail::Big);
            }
            if Instant::now() >= deadline {
                return Err(Fail::Other("took too long".into()));
            }
            f.write_all(&buf[..k]).map_err(io)?;
            if show && last.elapsed() > Duration::from_millis(250) {
                last = Instant::now();
                let pct = total
                    .filter(|t| *t > 0)
                    .map(|t| format!(" {}%", got * 100 / t))
                    .unwrap_or_default();
                eprint!(
                    "\r{} {}",
                    ui::bold("kea:"),
                    ui::dim(&format!(
                        "downloading {} {} MiB{pct}   ",
                        ui::clean(&src.file),
                        got >> 20
                    ))
                );
            }
        }
        if show {
            eprint!("\r\x1b[2K");
        }
        f.sync_all().map_err(io)?;
        if total.is_some_and(|t| t != got) {
            return Err(Fail::Other("download cut short".into()));
        }
        Ok(())
    })();
    match res {
        Ok(()) => fs::rename(&part, dest).map_err(|e| Fail::Other(e.to_string())),
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

fn cache_path(sum: &str) -> Option<PathBuf> {
    fsx::cache_sub("deep").ok().map(|d| d.join(sum))
}

fn known_clean(sum: &str, mode: Mode) -> bool {
    cache_path(sum)
        .and_then(|p| fsx::read_limited(&p, 128))
        .is_some_and(|b| b.trim_ascii() == format!("clean {VERSION} {mode:?}").as_bytes())
}

fn mark_clean(sum: &str, mode: Mode) {
    if let Some(p) = cache_path(sum) {
        let _ = fsx::write_atomic(&p, format!("clean {VERSION} {mode:?}").as_bytes());
    }
}

fn srcinfo_text(dir: &Path, out: &mut Deep) -> Option<String> {
    let path = dir.join(".SRCINFO");
    match fsx::read_limited(&path, 1 << 20) {
        Some(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        None => {
            if fs::symlink_metadata(&path).is_ok() {
                out.findings.push(rules::gap(
                    "unreadable",
                    ".SRCINFO",
                    "couldn't be read (too big, a link, or not yours), so kea didn't check the downloads",
                ));
            }
            None
        }
    }
}

pub fn volatile(dir: &Path, carch: &str) -> bool {
    match fsx::read_limited(&dir.join(".SRCINFO"), 1 << 20) {
        Some(b) => deep::volatile(&String::from_utf8_lossy(&b), carch),
        None => true,
    }
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Prebuilt => "a ready-made download, checking its programs and scripts",
        Mode::Source => "source code, checking for known bad files and programs",
    }
}

pub fn check(dir: &Path, name: &str, carch: &str, srcdest: &Path) -> Deep {
    let mut out = Deep::default();
    let Some(info) = srcinfo_text(dir, &mut out) else {
        return out;
    };
    for v in deep::vcs_sources(&info, carch)
        .into_iter()
        .filter(|v| !v.pinned)
    {
        out.findings.push(Finding {
            rule: "unpinned-vcs",
            sev: Sev::Medium,
            file: format!("source: {}", v.file),
            line: 0,
            why: "downloads the newest code from a git or other repository when it's built, so what kea checks can change by then".into(),
            snippet: v.url.chars().take(140).collect(),
        });
    }
    let srcs = deep::sources(&info, carch);
    if srcs.is_empty() {
        return out;
    }
    let mode = deep::mode_for(name, &srcs);
    let mut budget_left = budget();
    let cap = max_download();
    let dl_deadline = Instant::now() + download_budget();
    for src in &srcs {
        let path = srcdest.join(&src.file);
        if fs::symlink_metadata(&path).is_err() {
            match download(src, &path, cap, dl_deadline) {
                Ok(()) => {}
                Err(Fail::Big) => {
                    say(&format!(
                        "{} is bigger than {} MiB, so kea won't download it to look inside",
                        ui::clean(&src.file),
                        cap >> 20
                    ));
                    out.findings.push(rules::gap(
                        "oversize",
                        &format!("source: {}", src.file),
                        format!(
                            "is bigger than the {} MiB kea downloads to check, so it wasn't looked at",
                            cap >> 20
                        ),
                    ));
                    continue;
                }
                Err(Fail::Other(e)) => {
                    say(&format!(
                        "couldn't download {} to look inside ({e}), makepkg will try",
                        ui::clean(&src.file)
                    ));
                    if Instant::now() >= dl_deadline {
                        out.partial = true;
                    }
                    continue;
                }
            }
            if let Some(want) = &src.sha256 {
                match deep::file_sha256(&path) {
                    Ok(got) if &got == want => {}
                    _ => {
                        let _ = fs::remove_file(&path);
                        say(&format!(
                            "{} doesn't match its checksum, leaving it to makepkg",
                            ui::clean(&src.file)
                        ));
                        continue;
                    }
                }
            }
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(sum) = deep::file_sha256(&path) else {
            continue;
        };
        if let Some(why) = iocs::bad_hash(&sum) {
            if !out.iocs.contains(&why) {
                out.iocs.push(why);
            }
            continue;
        }
        if known_clean(&sum, mode) {
            continue;
        }
        if budget_left.is_zero() {
            out.partial = true;
            break;
        }
        say(&format!("looking inside {}", ui::clean(&src.file)));
        let start = Instant::now();
        let opts = Opts {
            mode,
            pkgname: name.to_string(),
            deadline: start + budget_left,
            max_bytes: MAX_BYTES,
        };
        let r = match deep::scan_path(&path, &src.file, &opts) {
            Ok(r) => r,
            Err(_) => {
                out.findings.push(rules::gap(
                    "unreadable",
                    &format!("source: {}", src.file),
                    "couldn't be opened to look inside, so it wasn't checked",
                ));
                continue;
            }
        };
        budget_left = budget_left.saturating_sub(start.elapsed());
        out.files += 1;
        out.partial |= r.partial;
        out.modes.push((src.file.clone(), r.mode));
        say(&format!(
            "checked {} as {}",
            ui::clean(&src.file),
            mode_name(r.mode)
        ));
        if !r.partial && r.findings.is_empty() && r.iocs.is_empty() {
            mark_clean(&sum, mode);
        }
        for i in r.iocs {
            if !out.iocs.contains(&i) {
                out.iocs.push(i);
            }
        }
        for mut f in r.findings {
            f.file = format!("source: {}", f.file);
            out.findings.push(f);
        }
    }
    if out.partial {
        say("some downloads were too big to check fully in time, kea checked what it could");
        if !out.findings.iter().any(|f| f.rule == "partial") {
            out.findings.push(rules::gap(
                "partial",
                "",
                "had downloads kea didn't get to check in time, so only part of the package was checked",
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn serve(body: Vec<u8>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = l.accept() {
                let mut req = [0u8; 2048];
                let _ = c.read(&mut req);
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(&body);
            }
        });
        format!("http://{addr}/f.bin")
    }

    fn src(url: String) -> Source {
        Source {
            file: "f.bin".into(),
            url,
            sha256: None,
        }
    }

    #[test]
    fn download_respects_the_size_cap() {
        let d = fsx::test_dir("dl-cap");
        let s = src(serve(vec![7u8; 4096]));
        let r = download(
            &s,
            &d.join("f.bin"),
            1024,
            Instant::now() + Duration::from_secs(10),
        );
        assert!(matches!(r, Err(Fail::Big)));
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn download_writes_a_private_file_and_leaves_no_part() {
        let d = fsx::test_dir("dl-ok");
        let s = src(serve(vec![7u8; 4096]));
        let r = download(
            &s,
            &d.join("f.bin"),
            1 << 20,
            Instant::now() + Duration::from_secs(10),
        );
        assert!(r.is_ok());
        assert_eq!(fs::read(d.join("f.bin")).unwrap().len(), 4096);
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn part_files_are_unique_per_call() {
        let d = Path::new("/tmp/x/f.bin");
        assert_ne!(part_path(d, "f.bin"), part_path(d, "f.bin"));
    }

    #[test]
    fn unpinned_git_source_is_a_finding_and_blocks_the_clean_record() {
        let d = fsx::test_dir("vcs");
        fs::write(
            d.join(".SRCINFO"),
            "pkgbase = x\n\tsource = git+https://e.org/x.git\n\tsha256sums = SKIP\n",
        )
        .unwrap();
        let o = check(&d, "x", "x86_64", &d);
        assert!(o.findings.iter().any(|f| f.rule == "unpinned-vcs"));
        assert!(volatile(&d, "x86_64"));
        let _ = fs::remove_dir_all(&d);
    }
}
