#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "kea",
    version,
    about = "Checks AUR packages for malware before they're built",
    after_help = "Exit codes: 0 clean, 2 suspicious, 3 known malware."
)]
struct Cli {
    #[arg(required_unless_present_any = ["dir", "makepkg_hook", "alpm_hook"], help = "AUR packages to check")]
    names: Vec<String>,
    #[arg(long, help = "Check a local folder with a PKGBUILD instead")]
    dir: Option<PathBuf>,
    #[arg(long, help = "Show every finding, even minor ones")]
    all: bool,
    #[arg(long, hide = true, conflicts_with_all = ["names", "dir", "all"])]
    makepkg_hook: Option<PathBuf>,
    #[arg(long, hide = true, conflicts_with_all = ["names", "dir", "all", "makepkg_hook"])]
    alpm_hook: bool,
    #[arg(long, hide = true, conflicts_with_all = ["dir", "all", "makepkg_hook", "alpm_hook"])]
    alpm_check: bool,
}

fn stdin_targets() -> Vec<String> {
    use std::io::Read;
    let mut s = String::new();
    let _ = std::io::stdin().take(1 << 20).read_to_string(&mut s);
    s.split_whitespace().map(str::to_string).collect()
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.makepkg_hook {
        Some(d) => kea::guard::makepkg_hook(&d),
        None if cli.alpm_hook => kea::guard::alpm_hook(&stdin_targets()),
        None if cli.alpm_check => kea::guard::alpm_check(&cli.names),
        None => kea::guard::scan_cmd(&cli.names, cli.dir.as_deref(), cli.all),
    };
    if let Err(e) = res {
        eprintln!("{} {e:#}", kea::ui::red("error:"));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        for a in [
            &["kea", "foo"][..],
            &["kea", "foo", "bar", "--all"],
            &["kea", "--dir", "/tmp/x"],
            &["kea", "--makepkg-hook", "/tmp/x"],
            &["kea", "--alpm-hook"],
            &["kea", "--alpm-check", "--", "foo", "bar"],
        ] {
            assert!(Cli::try_parse_from(a).is_ok(), "{a:?}");
        }
        for a in [
            &["kea"][..],
            &["kea", "foo", "--makepkg-hook", "/x"],
            &["kea", "foo", "--alpm-hook"],
        ] {
            assert!(Cli::try_parse_from(a).is_err(), "{a:?}");
        }
    }
}
