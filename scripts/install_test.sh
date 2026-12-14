#!/bin/sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export SERVERTESTER_BASE_URL="file://$d"
arch=$(uname -m)
case "$arch" in x86_64) arch=amd64;; aarch64) arch=arm64;; esac
file=serverok_$(uname -s | tr A-Z a-z)_$arch.tar.gz
install_test() { sh scripts/install.sh --install="$d/out" "$@" >/dev/null 2>&1; }
reject() { if install_test "$@" || [ -e "$d/out/serverok" ]; then echo "unexpected install" >&2; exit 1; fi; }
reject
printf '#!/bin/sh\nexit 0\n' > "$d/serverok"
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	# Reproduce root's default ownership restoration even on unprivileged CI.
	tar --owner=42424 --group=42424 -czf "$d/$file" -C "$d" serverok
	export TAR_OPTIONS=--same-owner
else
	tar -czf "$d/$file" -C "$d" serverok
fi
reject
install_test --no-verify
test -x "$d/out/serverok"
rm "$d/out/serverok"
echo 'bad  another' > "$d/checksums.txt"
reject
echo "bad  $file" > "$d/checksums.txt"
reject
reject --no-verify
(cd "$d" && (sha256sum "$file" 2>/dev/null || shasum -a 256 "$file") > checksums.txt)
install_test
cmp "$d/serverok" "$d/out/serverok"
test "$(ls -nd "$d/out/serverok" | awk '{print $3}')" = "$(id -u)"
