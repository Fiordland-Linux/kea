use crate::deep::{self, Mode, Opts, Source};
use crate::rules::Finding;
use crate::{fsx, iocs, ui};
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BYTES: u64 = 3 << 30;

#[derive(Default, Debug)]
pub struct Deep {
    pub findings: Vec<Finding>,
    pub iocs: Vec<&'static str>,
    pub partial: bool,
    pub files: usize,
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

fn download(src: &Source, dest: &Path) -> io::Result<()> {
    let part = dest.with_file_name(format!(".{}.kea-part", src.file));
    let resp = agent()
        .get(&src.url)
        .call()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let total: Option<u64> = resp.header("Content-Length").and_then(|v| v.parse().ok());
    let mut r = resp.into_reader();
    let res = (|| {
        let mut f = File::create(&part)?;
        let mut buf = vec![0u8; 1 << 16];
        let mut got: u64 = 0;
        let mut last = Instant::now();
        let show = tty();
        loop {
            let k = r.read(&mut buf)?;
            if k == 0 {
                break;
            }
            f.write_all(&buf[..k])?;
            got += k as u64;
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
        f.sync_all()?;
        if total.is_some_and(|t| t != got) {
            return Err(io::Error::other("download cut short"));
        }
        Ok(())
    })();
    match res {
        Ok(()) => fs::rename(&part, dest),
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

pub fn check(dir: &Path, name: &str, carch: &str, srcdest: &Path) -> Deep {
    let mut out = Deep::default();
    let Some(info) = fsx::read_limited(&dir.join(".SRCINFO"), 1 << 20) else {
        return out;
    };
    let srcs = deep::sources(&String::from_utf8_lossy(&info), carch);
    if srcs.is_empty() {
        return out;
    }
    let mode = deep::mode_for(name, &srcs);
    let mut budget_left = budget();
    for src in &srcs {
        let path = srcdest.join(&src.file);
        if fs::symlink_metadata(&path).is_err() {
            if let Err(e) = download(src, &path) {
                say(&format!(
                    "couldn't download {} to look inside ({e}), makepkg will try",
                    ui::clean(&src.file)
                ));
                continue;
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
        let Ok(r) = deep::scan_path(&path, &src.file, &opts) else {
            continue;
        };
        budget_left = budget_left.saturating_sub(start.elapsed());
        out.files += 1;
        out.partial |= r.partial;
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
    }
    out
}
