#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
nice -n 19 cargo build --release --target x86_64-unknown-linux-musl
nice -n 19 cargo build --release
out=target/site
stage=target/stage/kea
rm -rf target/stage "$out"
mkdir -p "$stage" "$out"
install -m755 target/release/kea "$stage/kea"
install -m755 target/x86_64-unknown-linux-musl/release/kea "$stage/kea-static"
install -m755 dist/kea-confirm "$stage/kea-confirm"
install -m644 dist/org.fiordland.kea.policy dist/makepkg.conf dist/kea.hook "$stage/"
tar --owner=0 --group=0 --sort=name --mtime=@0 -C target/stage -czf "$out/kea-$version-x86_64.tar.gz" kea
sum=$(sha256sum "$out/kea-$version-x86_64.tar.gz" | cut -d' ' -f1)
sed -e "s/@VERSION@/$version/" -e "s/@SHA256@/$sum/" dist/install.sh.in > "$out/install.sh"
echo "$sum  kea-$version-x86_64.tar.gz" > "$out/SHA256SUMS"
ls -la "$out"
