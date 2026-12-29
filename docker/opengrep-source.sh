#!/bin/sh
# Write the source of the Opengrep release docker/opengrep.txt pins, with its submodules, as the
# gzipped tar $1: scripts/site-kit.sh puts it in the kit beside the image, which holds the binary
# (UNVAR-274). GitHub's own tag archive leaves the submodules out. The tag must still name the
# pinned commit, and the tar must match the pinned SHA-256, or nothing is written.
# Needs git, gzip, awk and network access; takes about a minute.
set -eu
dest="$1"
pins="$(dirname "$0")/opengrep.txt"
repo="https://github.com/opengrep/opengrep"
# Test data that nothing in the build reads, under the Commons Clause, which does not allow
# selling it: docs/decisions.md, "Opengrep's source in the site kit".
left_out="tests/semgrep-rules"
binary="$(awk '$1 == "version" { print $2 }' "$pins")"
version="$(awk '$1 == "source" { print $2 }' "$pins")"
commit="$(awk '$1 == "source" { print $3 }' "$pins")"
sha256="$(awk '$1 == "source" { print $4 }' "$pins")"
if [ -z "$version" ] || [ -z "$commit" ] || [ -z "$sha256" ]; then
    echo "error: $pins pins no Opengrep source" >&2
    exit 1
fi
if [ "$version" != "$binary" ]; then
    echo "error: $pins pins Opengrep $binary but the source of $version" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work" "$dest.partial"' EXIT
trap 'exit 1' HUP INT TERM  # dash runs the line above on Ctrl-C only if the script exits
git init -q "$work/tree"
export GIT_DIR="$work/tree/.git" GIT_WORK_TREE="$work/tree"
git fetch -q --depth 1 "$repo" "refs/tags/v$version"
if [ "$(git rev-parse 'FETCH_HEAD^{commit}')" != "$commit" ]; then
    echo "error: Opengrep's tag v$version is not the commit $pins pins" >&2
    exit 1
fi

# One tree: the tagged commit's own, with each submodule's files at the commit it names.
git read-tree "$commit"
git cat-file blob "$commit:.gitmodules" > "$work/gitmodules"
git ls-files -s | awk '$1 == "160000"' > "$work/submodules"
while read -r _ sub _ path; do
    git update-index --force-remove "$path"
    [ "$path" != "$left_out" ] || continue
    name="$(git config -f "$work/gitmodules" --get-regexp '^submodule\..*\.path$' |
        awk -v path="$path" '$2 == path { sub(/\.path$/, "", $1); print $1 }')"
    git fetch -q --depth 1 "$(git config -f "$work/gitmodules" "$name.url")" "$sub"
    git read-tree --prefix="$path/" "$sub"
done < "$work/submodules"
if git ls-files -s | grep -q '^160000'; then
    echo "error: a submodule of Opengrep $version has submodules of its own" >&2
    exit 1
fi

# The same bytes on every machine: a commit with a fixed author and the release's date (the tar's
# times), and none of the user's git settings or attributes, which can change line endings and file
# modes (git before 2.32 reads the settings still, hence the first two on the command). The
# checksum is the tar's, because gzip's output differs between versions.
date="$(git show -s --format=%ct "$commit") +0000"
export GIT_AUTHOR_NAME=unvarnish GIT_AUTHOR_EMAIL=unvarnish GIT_AUTHOR_DATE="$date"
export GIT_COMMITTER_NAME=unvarnish GIT_COMMITTER_EMAIL=unvarnish GIT_COMMITTER_DATE="$date"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_ATTR_NOSYSTEM=1
all="$(git commit-tree -m "Opengrep $version" "$(git write-tree)")"
git -c core.autocrlf=false -c tar.umask=0002 -c core.attributesFile=/dev/null \
    archive --format=tar --prefix="opengrep-$version/" "$all" > "$work/source.tar"
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
found="$($sum "$work/source.tar" | awk '{ print $1 }')"
if [ "$found" != "$sha256" ]; then
    echo "error: Opengrep $version's source has SHA-256 $found, not the $sha256 $pins pins" >&2
    exit 1
fi
gzip -9n < "$work/source.tar" > "$dest.partial"
mv "$dest.partial" "$dest"
