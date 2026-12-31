#!/bin/sh
# airlock installer. Downloads the latest release binary for this machine,
# verifies it against checksums.txt, and installs it as `airlock`.
#
#   curl -fsSL https://raw.githubusercontent.com/jayhanphoon/airlock/main/install.sh | sh
#
# Optional environment:
#   AIRLOCK_VERSION   install this version (e.g. 0.1.0 or v0.1.0) instead of the latest
#   AIRLOCK_BIN_DIR   install directory (default: /usr/local/bin if writable, else ~/.local/bin)

set -eu

REPO="jayhanphoon/airlock"

die() {
	printf 'airlock install: %s\n' "$1" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

need uname
need curl
need tar
need mkdir

# Pick the release asset for this OS and CPU.
case "$(uname -s)" in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	*) die "unsupported OS: $(uname -s) (Windows: download the zip from https://github.com/$REPO/releases)" ;;
esac

case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "unsupported CPU: $(uname -m)" ;;
esac

# Resolve the version. The /releases/latest redirect avoids the GitHub API rate limit.
if [ -n "${AIRLOCK_VERSION:-}" ]; then
	tag="v${AIRLOCK_VERSION#v}"
else
	tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's#.*/tag/##')"
	case "$tag" in
		v*) ;;
		*) die "could not find the latest release" ;;
	esac
fi
version="${tag#v}"

asset="airlock_${version}_${os}_${arch}.tar.gz"
base="https://github.com/$REPO/releases/download/$tag"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/airlock-install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT INT TERM

printf 'Downloading airlock %s (%s/%s)...\n' "$tag" "$os" "$arch"
curl -fsSL -o "$tmp/$asset" "$base/$asset" || die "download failed: $base/$asset"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || die "download failed: checksums.txt"

# Verify the archive before anything runs.
expected="$(grep " $asset\$" "$tmp/checksums.txt" | awk '{print $1}')"
[ -n "$expected" ] || die "no checksum listed for $asset"
if command -v sha256sum >/dev/null 2>&1; then
	actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	actual="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"
else
	die "missing required command: sha256sum or shasum"
fi
[ "$actual" = "$expected" ] || die "checksum mismatch for $asset; not installing"

tar -xzf "$tmp/$asset" -C "$tmp" airlock || die "archive does not contain the airlock binary"

# Choose where to put it.
if [ -n "${AIRLOCK_BIN_DIR:-}" ]; then
	bin_dir="$AIRLOCK_BIN_DIR"
elif [ -w /usr/local/bin ]; then
	bin_dir=/usr/local/bin
else
	bin_dir="$HOME/.local/bin"
fi
mkdir -p "$bin_dir" || die "cannot create $bin_dir"
[ -w "$bin_dir" ] || die "cannot write to $bin_dir (set AIRLOCK_BIN_DIR to a writable directory)"

# Copy to a temp name in the target directory, then rename, so an interrupted install never leaves a half-written binary.
cp "$tmp/airlock" "$bin_dir/.airlock.new"
chmod 0755 "$bin_dir/.airlock.new"
mv -f "$bin_dir/.airlock.new" "$bin_dir/airlock"

printf 'Installed airlock %s to %s/airlock\n' "$tag" "$bin_dir"

case ":$PATH:" in
	*":$bin_dir:"*) ;;
	*)
		printf '\nNote: %s is not on your PATH. Add this to your shell profile:\n' "$bin_dir"
		printf '  export PATH="%s:$PATH"\n' "$bin_dir"
		;;
esac

printf '\nNext: quit your MCP clients, then run:\n  airlock --auto-wrap\n'
