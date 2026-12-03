use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const SAFE_PATH: &str = "/usr/local/bin:/usr/bin";

pub fn command(cmd: &str) -> Command {
    let mut c = Command::new(cmd);
    c.env("PATH", SAFE_PATH);
    c
}

pub fn output<I, S>(cmd: &str, args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let (ok, out) = output_any(cmd, args)?;
    ok.then_some(out)
}

pub fn output_any<I, S>(cmd: &str, args: I) -> Option<(bool, String)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let out = command(cmd)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

pub fn succeeds<I, S>(cmd: &str, args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    command(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run<I, S>(cmd: &str, args: I, dir: Option<&Path>) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut c = command(cmd);
    c.args(args);
    if let Some(d) = dir {
        c.current_dir(d);
    }
    let status = c
        .status()
        .with_context(|| format!("couldn't start {cmd}"))?;
    if !status.success() {
        bail!("{cmd} failed ({status})");
    }
    Ok(())
}

pub fn parse_euid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok())
}

pub fn euid() -> u32 {
    static U: OnceLock<u32> = OnceLock::new();
    *U.get_or_init(|| {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_euid(&s))
            .unwrap_or_else(|| {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
            })
    })
}

pub fn has(bin: &str) -> bool {
    std::env::split_paths(SAFE_PATH).any(|d| d.join(bin).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_get_a_fixed_path() {
        let c = command("git");
        let path = c
            .get_envs()
            .find(|(k, _)| *k == "PATH")
            .and_then(|(_, v)| v);
        assert_eq!(path, Some(OsStr::new("/usr/local/bin:/usr/bin")));
    }

    #[test]
    fn euid_parsing() {
        let s = "Name:\tkea\nUid:\t1000\t1001\t1000\t1000\nGid:\t1\n";
        assert_eq!(parse_euid(s), Some(1001));
        assert_eq!(parse_euid("Name: x\n"), None);
        assert_eq!(parse_euid("Uid:\tabc\tdef\n"), None);
    }
}
