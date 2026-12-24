#!/bin/sh
# generate-plugin-cache-manifest.sh — build manifest.json for an offline
# plugin cache directory (R5-A-H1).
#
# The daemon refuses to install packages from an offline cache that has
# no manifest.json (verifyAndCollectOfflinePackages fails closed), so a
# cache populated by a builder, USB stage, or image build MUST be
# accompanied by a manifest produced by this script, run on the machine
# that staged the packages (the hashes are computed from the bytes
# actually present in the cache dir).
#
# Usage:
#   packaging/generate-plugin-cache-manifest.sh <cache-dir> [osFamily] [version]
#
#   <cache-dir>   root of the offline cache, e.g. /var/lib/eluvixos/plugin-cache
#                 (must contain debian/ and/or alpine/ subdirectories)
#   osFamily      debian | alpine (default: both)
#   version       manifest version string (default: the repo VERSION file,
#                 else "unknown")
#
# Each manifest.json written lists every *.deb (debian) or *.apk (alpine)
# regular file in that OS directory with its sha256, package name, and
# (for .deb) the Depends parsed from the package control data when
# dpkg-deb is available. Symlinks are refused, never hashed.
# The manifest itself is NOT signed: it is only as trustworthy as the
# machine that generated it — generate it on the builder, ship it with
# the cache, and treat a cache whose manifest does not match its files
# as tampered (the daemon verifies every listed hash at install time).
set -eu

CACHE_DIR=${1:-}
OS_ARG=${2:-}
VERSION_ARG=${3:-}

if [ -z "$CACHE_DIR" ]; then
  echo "usage: $0 <cache-dir> [debian|alpine] [version]" >&2
  exit 2
fi
if [ ! -d "$CACHE_DIR" ]; then
  echo "error: cache dir $CACHE_DIR does not exist" >&2
  exit 1
fi

if [ -z "$VERSION_ARG" ]; then
  if [ -f "$(dirname "$0")/../VERSION" ]; then
    VERSION_ARG=$(cat "$(dirname "$0")/../VERSION" | tr -d '[:space:]')
  else
    VERSION_ARG="unknown"
  fi
fi

# json_escape: escape a string for inclusion in a JSON double-quoted value.
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g'
}

gen_one() {
  os_family=$1
  os_dir="$CACHE_DIR/$os_family"
  if [ "$os_family" = "debian" ]; then ext="deb"; else ext="apk"; fi
  if [ ! -d "$os_dir" ]; then
    echo "skip: $os_dir does not exist"
    return 0
  fi
  manifest="$os_dir/manifest.json"
  tmp="$manifest.tmp.$$"
  trap 'rm -f "$tmp"' EXIT INT TERM

  {
    printf '{\n  "osFamily": "%s",\n  "version": "%s",\n  "files": [' "$os_family" "$(json_escape "$VERSION_ARG")"
    first=1
    for f in "$os_dir"/*."$ext"; do
      [ -e "$f" ] || continue
      name=$(basename "$f")
      if [ -L "$f" ]; then
        echo "error: refusing to hash symlink $f" >&2
        exit 1
      fi
      if [ ! -f "$f" ]; then
        continue
      fi
      sum=$(sha256sum "$f" | awk '{print $1}')
      pkg=""
      depends=""
      if [ "$os_family" = "debian" ] && command -v dpkg-deb >/dev/null 2>&1; then
        pkg=$(dpkg-deb -f "$f" Package 2>/dev/null || true)
        depends=$(dpkg-deb -f "$f" Depends 2>/dev/null || true)
      elif [ "$os_family" = "alpine" ] && command -v tar >/dev/null 2>&1; then
        pkginfo=$(tar -ixOzf "$f" .PKGINFO 2>/dev/null || tar -xOzf "$f" .PKGINFO 2>/dev/null || true)
        if [ -n "$pkginfo" ]; then
          pkg=$(printf '%s\n' "$pkginfo" | sed -n 's/^pkgname *= *//p' | head -n 1 | tr -d '\r')
          depends=$(printf '%s\n' "$pkginfo" | sed -n 's/^depend *= *//p' | tr -d '\r' | paste -sd ',' -)
        fi
      fi
      if [ -z "$pkg" ]; then
        # Fall back to the filename convention: <pkg>_<version>_<arch>.deb
        # or <pkg>-<version>.apk.
        if [ "$os_family" = "debian" ]; then
          pkg=${name%%_*}
        else
          pkg=$(printf '%s' "$name" | sed -E 's/-[0-9].*\.apk$//')
        fi
      fi
      if [ $first -eq 1 ]; then first=0; else printf ','; fi
      printf '\n    {"filename": "%s", "sha256": "%s", "package": "%s"' \
        "$(json_escape "$name")" "$sum" "$(json_escape "$pkg")"
      if [ -n "$depends" ]; then
        # Depends/depend is comma-separated (plus Debian `|` alternatives);
        # keep only bare package names for the daemon's closure walk.
        dep_json=""
        seen_deps=""
        old_ifs=$IFS; IFS=',|'
        set -f
        for dep in $depends; do
          dep=$(printf '%s' "$dep" | awk '{print $1}' | tr -d ' ')
          [ -n "$dep" ] || continue
          if [ "$os_family" = "debian" ]; then
            dep=${dep%%:*}
          else
            case "$dep" in
              '!'*) continue ;;
            esac
            dep=${dep%%[<>=~]*}
          fi
          [ -n "$dep" ] || continue
          case ",$seen_deps," in
            *,"$dep",*) continue ;;
          esac
          seen_deps="${seen_deps:+$seen_deps,}$dep"
          if [ -n "$dep_json" ]; then dep_json="$dep_json, "; fi
          dep_json="$dep_json\"$(json_escape "$dep")\""
        done
        set +f
        IFS=$old_ifs
        if [ -n "$dep_json" ]; then
          printf ', "depends": [%s]' "$dep_json"
        fi
      fi
      printf '}'
    done
    printf '\n  ]\n}\n'
  } > "$tmp"
  mv "$tmp" "$manifest"
  trap - EXIT INT TERM
  echo "wrote $manifest"
}

case "$OS_ARG" in
  ""|both) gen_one debian; gen_one alpine ;;
  debian) gen_one debian ;;
  alpine) gen_one alpine ;;
  *) echo "error: osFamily must be debian or alpine, got '$OS_ARG'" >&2; exit 2 ;;
esac
