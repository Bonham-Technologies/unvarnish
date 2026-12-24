#!/bin/sh
# Download the Opengrep binary docker/opengrep.txt pins for this machine, check its SHA-256 and
# install it, unmodified, as $1. The Dockerfile and CI both run this; a file that does not match
# its pin is deleted and fails the build (UNVAR-254).
set -eu
dest="$1"
pins="$(dirname "$0")/opengrep.txt"
arch="$(dpkg --print-architecture)"
version="$(awk '$1 == "version" { print $2 }' "$pins")"
file="$(awk -v arch="$arch" '$1 == arch { print $2 }' "$pins")"
sha256="$(awk -v arch="$arch" '$1 == arch { print $3 }' "$pins")"
if [ -z "$version" ] || [ -z "$file" ] || [ -z "$sha256" ]; then
    echo "error: $pins pins no Opengrep for $arch" >&2
    exit 1
fi
mkdir -p "$(dirname "$dest")"
trap 'rm -f "$dest.download"' EXIT
python3 -c "import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])" \
    "https://github.com/opengrep/opengrep/releases/download/v$version/$file" "$dest.download"
echo "$sha256  $dest.download" | sha256sum -c -
chmod 755 "$dest.download"
mv "$dest.download" "$dest"
"$dest" --version
