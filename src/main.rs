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
    #[arg(required_unless_present_any = ["dir", "makepkg_hook"], help = "AUR packages to check")]
    names: Vec<String>,
    #[arg(long, help = "Check a local folder with a PKGBUILD instead")]
    dir: Option<PathBuf>,
    #[arg(long, help = "Show every finding, even minor ones")]
    all: bool,
    #[arg(long, hide = true, conflicts_with_all = ["names", "dir", "all"])]
    makepkg_hook: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.makepkg_hook {
        Some(d) => kea::guard::makepkg_hook(&d),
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
        ] {
            assert!(Cli::try_parse_from(a).is_ok(), "{a:?}");
        }
        for a in [&["kea"][..], &["kea", "foo", "--makepkg-hook", "/x"]] {
            assert!(Cli::try_parse_from(a).is_err(), "{a:?}");
        }
    }
}
