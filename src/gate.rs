use crate::sys;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::Stdio;

const CHKPWD: &str = "/usr/bin/unix_chkpwd";
const CONFIRM: &str = "/usr/lib/kea/kea-confirm";
const TRIES: usize = 3;

pub fn check_with(helper: &Path, user: &str, password: &str) -> bool {
    let child = std::process::Command::new(helper)
        .args([user, "nonull"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(password.as_bytes());
        let _ = stdin.write_all(b"\0");
    }
    child.wait().is_ok_and(|s| s.success())
}

fn user_name() -> Option<String> {
    let name = sys::output("id", ["-un"])?.trim().to_string();
    (!name.is_empty() && !name.contains(['\0', '/', '\n'])).then_some(name)
}

fn terminal(user: &str) -> bool {
    for left in (0..TRIES).rev() {
        let Ok(pw) = rpassword::prompt_password(format!(
            "   Type the password for {user} to go ahead anyway: "
        )) else {
            return false;
        };
        if pw.is_empty() {
            return false;
        }
        if check_with(Path::new(CHKPWD), user, &pw) {
            return true;
        }
        if left > 0 {
            eprintln!(
                "   That's not it, {left} more {}.",
                if left == 1 { "try" } else { "tries" }
            );
        }
    }
    false
}

fn polkit() -> bool {
    if !Path::new(CONFIRM).is_file() || !sys::has("pkexec") {
        return false;
    }
    sys::command("pkexec")
        .arg(CONFIRM)
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn password_ok() -> bool {
    if sys::euid() == 0 {
        return false;
    }
    let tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if tty && Path::new(CHKPWD).is_file() {
        if let Some(user) = user_name() {
            return terminal(&user);
        }
    }
    polkit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn helper_gets_user_and_password() {
        let d = crate::fsx::test_dir("kea-gate");
        let fake = d.join("chk");
        std::fs::write(
            &fake,
            "#!/bin/bash\n[ \"$1\" = alice ] && [ \"$2\" = nonull ] || exit 9\nIFS= read -r -d '' pw\n[ \"$pw\" = 'right one' ]\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_with(&fake, "alice", "right one"));
        assert!(!check_with(&fake, "alice", "nope"));
        assert!(!check_with(&fake, "bob", "right one"));
        assert!(!check_with(&d.join("missing"), "alice", "right one"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
