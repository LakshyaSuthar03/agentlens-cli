#!/bin/sh
# AgentLens collector installer for macOS and Linux.
#
#   curl -fsSL https://github.com/<owner>/agentlens-cli/releases/latest/download/install.sh | sh
#
# Downloads the release archive for this OS/CPU, verifies its SHA-256 against the release's
# SHA256SUMS, and installs `agentlens` into ~/.local/bin. No sudo, no other changes.
#
# Environment variables:
#   AGENTLENS_VERSION        release tag to install, e.g. v0.1.0 (default: latest)
#   AGENTLENS_INSTALL_DIR    where to put the binary (default: ~/.local/bin)
#   AGENTLENS_REPO           GitHub owner/name of the public CLI repo (filled in for release copies:
#                            <owner>/agentlens-cli)
#   AGENTLENS_DOWNLOAD_BASE  alternative base URL or local directory holding the archives
#                            and SHA256SUMS (mirrors, testing)
#   AGENTLENS_PRINT_BASE=1   print the download location that would be used, then exit
#
# Everything runs inside main(), so a partially downloaded script does nothing.

set -eu

err() {
	printf 'agentlens-install: error: %s\n' "$*" >&2
	exit 1
}

say() {
	printf '%s\n' "$*"
}

need() {
	command -v "$1" >/dev/null 2>&1
}

detect_target() {
	os=$(uname -s)
	arch=$(uname -m)
	case "$os" in
	Linux) os_part="unknown-linux-musl" ;;
	Darwin) os_part="apple-darwin" ;;
	*) err "unsupported OS '$os' (on Windows use install.ps1)" ;;
	esac
	case "$arch" in
	x86_64 | amd64) arch_part="x86_64" ;;
	arm64 | aarch64) arch_part="aarch64" ;;
	*) err "unsupported CPU architecture '$arch'" ;;
	esac
	# An x86_64 shell under Rosetta on Apple silicon: install the native arm64 build.
	if [ "$os" = "Darwin" ] && [ "$arch_part" = "x86_64" ] &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
		arch_part="aarch64"
	fi
	printf '%s-%s' "$arch_part" "$os_part"
}

# fetch <base> <name> <dest>
fetch() {
	case "$1" in
	https://*)
		if need curl; then
			curl --proto '=https' --tlsv1.2 -fsSL "$1/$2" -o "$3" || err "download failed: $1/$2"
		elif need wget; then
			wget -q --https-only -O "$3" "$1/$2" || err "download failed: $1/$2"
		else
			err "curl or wget is required"
		fi
		;;
	http://*) err "refusing to download over plain HTTP: $1" ;;
	*)
		[ -f "$1/$2" ] || err "not found: $1/$2"
		cp "$1/$2" "$3"
		;;
	esac
}

sha256_of() {
	if need sha256sum; then
		sha256sum "$1" | awk '{print $1}'
	elif need shasum; then
		shasum -a 256 "$1" | awk '{print $1}'
	elif need openssl; then
		openssl dgst -sha256 -r "$1" | awk '{print $1}'
	else
		err "sha256sum, shasum or openssl is required to verify the download"
	fi
}

main() {
	repo="${AGENTLENS_REPO:-__AGENTLENS_REPO__}"
	# Release builds substitute the repo placeholder above with the real repo; this
	# copy is split in two so the check below still recognises an unfilled placeholder.
	placeholder="__AGENTLENS_""REPO__"
	version="${AGENTLENS_VERSION:-latest}"
	install_dir="${AGENTLENS_INSTALL_DIR:-$HOME/.local/bin}"

	if [ -n "${AGENTLENS_DOWNLOAD_BASE:-}" ]; then
		base="${AGENTLENS_DOWNLOAD_BASE%/}"
	else
		if [ -z "$repo" ] || [ "$repo" = "$placeholder" ]; then
			err "no download source configured; set AGENTLENS_REPO=owner/name"
		fi
		if [ "$version" = "latest" ]; then
			base="https://github.com/$repo/releases/latest/download"
		else
			base="https://github.com/$repo/releases/download/$version"
		fi
	fi

	if [ -n "${AGENTLENS_PRINT_BASE:-}" ]; then
		printf '%s\n' "$base"
		return 0
	fi

	need tar || err "tar is required"
	target=$(detect_target)
	asset="agentlens-$target.tar.gz"

	tmp=$(mktemp -d 2>/dev/null || mktemp -d -t agentlens)
	trap 'rm -rf "$tmp"' EXIT INT TERM

	say "Downloading $asset ..."
	fetch "$base" "$asset" "$tmp/$asset"
	fetch "$base" "SHA256SUMS" "$tmp/SHA256SUMS"

	expected=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
	[ -n "$expected" ] || err "$asset is not listed in SHA256SUMS"
	actual=$(sha256_of "$tmp/$asset")
	if [ "$expected" != "$actual" ]; then
		err "checksum mismatch for $asset (expected $expected, got $actual); nothing was installed"
	fi
	say "Checksum verified (sha256 $actual)."

	mkdir "$tmp/x"
	tar -xzf "$tmp/$asset" -C "$tmp/x"
	[ -f "$tmp/x/agentlens" ] || err "archive does not contain the agentlens binary"

	mkdir -p "$install_dir"
	# Copy next to the destination, then rename: replaces an existing binary atomically.
	cp "$tmp/x/agentlens" "$install_dir/.agentlens.new"
	chmod 0755 "$install_dir/.agentlens.new"
	mv -f "$install_dir/.agentlens.new" "$install_dir/agentlens"

	say "Installed $("$install_dir/agentlens" version) to $install_dir/agentlens"
	case ":$PATH:" in
	*":$install_dir:"*) ;;
	*) say "Note: $install_dir is not on your PATH. Add it with: export PATH=\"$install_dir:\$PATH\"" ;;
	esac
	say "Next: run 'agentlens scan'. It works offline and uploads nothing."
}

main "$@"
