#!/usr/bin/env bash
# Build the air-gapped site kit: an Unvarnish image with every common ecosystem's offline
# advisory database, the end-of-life data bundle and the exploit data bundle (CISA KEV and
# EPSS), saved as a tarball with checksums, the source of the Opengrep in the image, a runbook,
# the user docs, and an example on-prem engagement config. Run on a machine with internet access;
# carry dist/site-kit-<version>/ to the client site. CONTAINER=podman builds it with Podman;
# either runtime loads the kit.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)}"
ECOSYSTEMS="PyPI npm Go Maven crates.io NuGet RubyGems Packagist"
OUT="dist/site-kit-$VERSION"
IMAGE="unvarnish:$VERSION"
CONTAINER="${CONTAINER:-docker}"
SAVE=(save)
case "$CONTAINER" in
    docker) OTHER=podman ;;
    podman)
        OTHER=docker
        # Podman would save unvarnish:<v> as localhost/unvarnish:<v>, a name the runbook's
        # unvarnish:<v> does not match in Docker. The full name is local, never pushed.
        IMAGE="docker.io/library/$IMAGE"
        SAVE=(save --format docker-archive)
        ;;
    *) echo "error: CONTAINER must be docker or podman, not '$CONTAINER'" >&2; exit 2 ;;
esac
command -v "$CONTAINER" >/dev/null || {
    echo "error: $CONTAINER is not on PATH; install it, or build with CONTAINER=$OTHER" >&2
    exit 1
}

mkdir -p "$OUT"
# LGPL-2.1: whoever gets the image's Opengrep gets its source too (UNVAR-274). First, so that a
# source that does not match its pin stops the build before the image does its work.
OPENGREP="$(sed -n 's/^version //p' docker/opengrep.txt)"
echo "Fetching the source of Opengrep $OPENGREP"
find "$OUT" -name 'opengrep-*-source.tar.gz' -delete  # an earlier build's
sh docker/opengrep-source.sh "$OUT/opengrep-$OPENGREP-source.tar.gz"

echo "Building $IMAGE with end-of-life data, exploit data and offline advisories for:" \
    "$ECOSYSTEMS"
"$CONTAINER" build --build-arg OSV_ECOSYSTEMS="$ECOSYSTEMS" --build-arg EOL_DATA=fetch \
    --build-arg EXPLOIT_DATA=fetch \
    --label "org.opencontainers.image.version=$VERSION" \
    --label "org.opencontainers.image.revision=$(git rev-parse --short HEAD)" \
    -t "$IMAGE" .

echo "Checking the image"
"$CONTAINER" run --rm --network none --entrypoint sh "$IMAGE" -c '
    unvarnish --help >/dev/null &&
    gitleaks version >/dev/null && osv-scanner --version >/dev/null &&
    opengrep --version >/dev/null &&
    pandoc --version >/dev/null && dot -V 2>/dev/null &&
    unvarnish grammars status &&
    test -s /opt/osv/DATE && echo "advisory database dated $(cat /opt/osv/DATE)" &&
    eol=$(python -c "from unvarnish.analysis.eol import bundle_date; print(bundle_date() or \"\")") &&
    if [ -n "$eol" ]; then echo "end-of-life data dated $eol"; else
        echo "error: no readable end-of-life bundle in $UNVARNISH_EOL_DIR" >&2; exit 1; fi &&
    exploit=$(python -c "from unvarnish.analysis.vulndata import bundle_date; print(bundle_date() or \"\")") &&
    if [ -n "$exploit" ]; then echo "exploit data dated $exploit"; else
        echo "error: no readable exploit data bundle in $UNVARNISH_EOL_DIR" >&2; exit 1; fi &&
    unvarnish doctor'

echo "Saving the image"
"$CONTAINER" "${SAVE[@]}" "$IMAGE" | gzip > "$OUT/unvarnish-$VERSION.tar.gz"
cp docs/site-kit.md "$OUT/RUNBOOK.md"
cp NOTICE "$OUT/NOTICE"
cp examples/engagement-onprem.yaml "$OUT/engagement-onprem.yaml"
# The user docs unvarnish.tech/docs/ is built from, for a site that cannot reach it: README.md
# at the root and the rest under docs/, so README's links to docs/operations.md resolve.
mkdir -p "$OUT/docs"
cp README.md "$OUT/README.md"
cp docs/faq.md docs/operations.md "$OUT/docs/"

# Every file in the kit, subfolders included, by its path relative to the kit.
checksums() {
    find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z |
        if command -v sha256sum >/dev/null; then xargs -0 sha256sum; else xargs -0 shasum -a 256; fi
}
(cd "$OUT" && checksums > SHA256SUMS)
echo "Site kit written to $OUT:"
ls -lh "$OUT"
