use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const SYSTEM: &str = "/etc/kea/config.toml";

#[derive(Deserialize, Default)]
struct System {
    enabled: Option<bool>,
    deep: Option<bool>,
}

fn enabled_from(text: &str) -> bool {
    toml::from_str::<System>(text)
        .ok()
        .and_then(|s| s.enabled)
        .unwrap_or(true)
}

fn deep_from(text: &str) -> bool {
    toml::from_str::<System>(text)
        .ok()
        .and_then(|s| s.deep)
        .unwrap_or(true)
}

fn system_text(p: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

fn enabled_at(p: &Path) -> bool {
    system_text(p).is_none_or(|t| enabled_from(&t))
}

pub fn enabled() -> bool {
    enabled_at(Path::new(SYSTEM))
}

pub fn deep() -> bool {
    std::env::var("KEA_DEEP").map_or(true, |v| v != "0")
        && system_text(Path::new(SYSTEM)).is_none_or(|t| deep_from(&t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_is_root_only() {
        assert!(enabled_from(""));
        assert!(enabled_from("enabled = true"));
        assert!(!enabled_from("enabled = false"));
        assert!(enabled_from("enabled = nonsense ["));
        assert!(deep_from("enabled = true"));
        assert!(!deep_from("deep = false"));
        let d = crate::fsx::test_dir("switch");
        let f = d.join("config.toml");
        std::fs::write(&f, "enabled = false\n").unwrap();
        assert!(enabled_at(&f));
        assert!(enabled_at(&d.join("missing")));
        let _ = std::fs::remove_dir_all(&d);
    }
}
