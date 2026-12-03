# kea

kea checks AUR packages for malware before they get built. It reads the build files the way a shell would and looks for the tricks real AUR attacks have used: downloading a script and running it straight away, decoding hidden payloads, reverse shells, sending your SSH keys or browser logins somewhere, sneaking things into your shell startup files, crontab or sudoers, crypto miners, and so on. It also weighs who uploaded the package and when, so a "patched" copy of a browser that went up yesterday gets a lot less trust than a package that has been around for years.

It also looks for code that's been hidden on purpose: text split up with quotes or backslashes, built from variables, written as hex or `\x` escapes, reversed, or packed in base64 or gzip (even several layers deep). kea undoes those tricks and checks what comes out.

Before makepkg builds, kea downloads the package's sources itself (into the same place makepkg uses, so nothing is downloaded twice) and looks inside them: `.deb`, `.tar.*`, `.zip` and archives inside archives. It checks the programs and scripts in there for reverse shells, crypto miners, password stealers that go after other apps' logins, Discord and Telegram webhooks, programs packed to hide what they are, and known bad files by their SHA-256 hash (that list of hashes is empty for now, so today this only matches known bad text and names). Scripts in a download, including install scripts like a `.deb`'s `postinst`, get the same checks as the build files. kea decides whether a download is a ready-made program or source code by what's inside it (programs or a `.deb` inside mean ready-made), not by the package's name, and says which one it used. This adds about a second for most `-bin` packages. kea looks for up to 8 seconds, and never calls a package clean when it ran out of time, found formats it can't open (`.lz4`, `.7z`, `.rar`, `.rpm`, `.lzip`, `.lzma`, `.cab`), couldn't read a file, or skipped a download over 512 MiB: it shows that as a finding and asks before building. Files that were checked before are remembered by hash and skipped.

- Looks clean: you see nothing, the build carries on. A package that downloads from a git repository, or from a link with no checksum, is checked again every time, because what's behind the link can change without the package changing. Git sources without a pinned `commit=` or `tag=` are flagged, and kea doesn't look inside git sources.
- Looks suspicious: kea shows what it found and asks for your password before anything is built, even with `--noconfirm` or `--yes`. Once you approve a version, kea won't ask again until it changes.
- Matches known AUR malware (such as the 2025 CHAOS RAT uploads): the build is stopped.

Check something without building it:

```sh
kea some-package
kea --dir ./my-pkgbuild --all
```

Once installed, kea runs whenever you build AUR packages with paru, yay or plain `makepkg`, through a small makepkg hook in `/etc/makepkg.conf.d/kea.conf`. Apps that build without makepkg, like Shelly, are covered by a pacman hook (`/usr/share/libalpm/hooks/00-kea.hook`) that checks AUR packages right before they're installed, using the build folder the app left behind. [tawaki](https://github.com/Fiordland-Linux/tawaki), Fiordland's package manager, also uses it to check a whole dependency tree up front. It only checks folders cloned from `aur.archlinux.org`, so your own PKGBUILDs are left alone. When kea can't check something it prints one dim line starting with "kea didn't check this" (a folder that isn't a git clone, for example a snapshot tarball, or running as root), so "not checked" never looks the same as "clean".

kea is on for everyone. To turn it off for the whole system, an admin can put this in `/etc/kea/config.toml` (it has to be owned by root and not writable by anyone else, so a user setting or a package can't switch it off for you):

```toml
enabled = false
```

To keep kea but skip looking inside downloads, use `deep = false` there, or set `KEA_DEEP=0` for one build. `KEA_DEEP_SECS` changes the time limit for looking inside downloads (default 8), `KEA_MAX_DOWNLOAD_MIB` the biggest download kea fetches to check (default 512) and `KEA_DOWNLOAD_SECS` how long all of kea's downloads for one package may take (default 600).

kea catches common AUR attacks. It reads up to 32 MiB of each build file and up to 5000 files; going past either shows up as a finding instead of being skipped. It stops looking at dependencies after 600 packages and says so. An earlier version was tested against about 4,400 real AUR packages (the 2,500 most popular, 1,500 random ones and the newest uploads), where it warned on 3, each of which really does something worth a look at install time, and against a few hundred hand-made malicious ones (all caught). It also checked, in that earlier version, the downloads of 18 popular `-bin` packages (Brave, Cursor, Calibre, Beeper, AnyDesk and others) without a false alarm. It isn't a guarantee: kea has no signed rule or hash feed yet, so its list of known bad things only changes when kea is updated. A careful attacker can still hide something it doesn't recognise, and for packages built from source kea only checks the source for known bad files and ready-made programs, not the code itself, so only install AUR packages you trust.

## Install

On Fiordland Linux kea comes with the system. On Arch Linux or any Arch-based distro (CachyOS, EndeavourOS, Manjaro, Garuda and so on):

```sh
curl -fsSL https://fiordlandlinux.org/kea/install.sh | sh
```

It installs one static program (no dependencies), the makepkg hook and the pacman hook, and checks the download against its SHA-256 before installing. Remove it again with:

```sh
curl -fsSL https://fiordlandlinux.org/kea/install.sh | sh -s -- --uninstall
```

Or build it yourself:

```sh
git clone https://github.com/Fiordland-Linux/kea
cd kea
cargo build --release
sudo install -Dm755 target/release/kea /usr/bin/kea
sudo install -Dm644 dist/makepkg.conf /etc/makepkg.conf.d/kea.conf
sudo install -Dm755 dist/kea-confirm /usr/lib/kea/kea-confirm
sudo install -Dm644 dist/kea.hook /usr/share/libalpm/hooks/00-kea.hook
sudo install -Dm644 dist/org.fiordland.kea.policy /usr/share/polkit-1/actions/org.fiordland.kea.policy
```

The polkit files are only needed for the password prompt when there's no terminal, like a graphical AUR helper. `dist/release.sh` builds the static release and the install script.

## Contributing

Found a false alarm, or a malicious package kea missed? Open an issue with the package name, or the PKGBUILD if it's already been taken down. New rules go in `src/rules.rs` with a test next to them.

For security problems in kea itself, see [SECURITY.md](SECURITY.md).

## License

GPL-3.0-only
