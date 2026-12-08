#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGING_DIR="${ROOT_DIR}/results/staging"
SYMBOL_STORE="${ROOT_DIR}/symbol-store"
MANIFEST="${ROOT_DIR}/results/build-manifest.tsv"
BUILD_DOCKER="${BUILD_DOCKER:-1}"

mkdir -p "$STAGING_DIR" "$SYMBOL_STORE" "$(dirname "$MANIFEST")"

# Header for machine-readable build manifest
printf "target\tlang\tbase_image\tbin_path\tbuild_id\thas_debuginfo\tstrip_mode\n" > "$MANIFEST"

extract_gnu_build_id() {
    readelf -n "$1" | awk '/Build ID:/ {print $3; exit}'
}

split_and_strip() {
    local bin="$1"
    local bid
    bid="$(extract_gnu_build_id "$bin")"
    if [[ -z "$bid" ]]; then
        echo "ERROR: $bin is missing .note.gnu.build-id!" >&2
        exit 1
    fi
    mkdir -p "${SYMBOL_STORE}/${bid}"
    objcopy --only-keep-debug "$bin" "${SYMBOL_STORE}/${bid}/debuginfo"
    strip --strip-all "$bin"
    echo "$bid"
}

package_image() {
    local target="$1"
    local dockerfile="$2"
    local rel_bin="$3"
    if [[ "$BUILD_DOCKER" == "1" ]]; then
        docker build -q \
            -f "${ROOT_DIR}/${dockerfile}" \
            --build-arg "BIN_PATH=${rel_bin}" \
            -t "unwinding/${target}:latest" \
            "$ROOT_DIR" >/dev/null
        echo "  [docker] built unwinding/${target}:latest"
    fi
}

echo "=== Phase 1: Compiling Workloads & Separating Debuginfo ==="

# ---------------------------------------------------------------------------
# 1. C targets (GCC 16)
# ---------------------------------------------------------------------------
C_SRC="${ROOT_DIR}/workloads/c-app/main.c"

echo "[1/9] c-o2-stripped (-O2 -fomit-frame-pointer + split debug + strip)"
mkdir -p "${STAGING_DIR}/c-o2-stripped"
gcc -O2 -g3 -fomit-frame-pointer -Wl,--build-id=sha1 -Wall -Wextra -Werror \
    "$C_SRC" -o "${STAGING_DIR}/c-o2-stripped/app"
BID="$(split_and_strip "${STAGING_DIR}/c-o2-stripped/app")"
printf "c-o2-stripped\tc\tglibc-dynamic\tresults/staging/c-o2-stripped/app\t%s\tyes\tstrip-all\n" "$BID" >> "$MANIFEST"
package_image "c-o2-stripped" "workloads/Dockerfile.wolfi-glibc" "results/staging/c-o2-stripped/app"

echo "[2/9] c-o2-fp-stripped (-O2 -fno-omit-frame-pointer + split debug + strip)"
mkdir -p "${STAGING_DIR}/c-o2-fp-stripped"
gcc -O2 -g3 -fno-omit-frame-pointer -Wl,--build-id=sha1 -Wall -Wextra -Werror \
    "$C_SRC" -o "${STAGING_DIR}/c-o2-fp-stripped/app"
BID="$(split_and_strip "${STAGING_DIR}/c-o2-fp-stripped/app")"
printf "c-o2-fp-stripped\tc\tglibc-dynamic\tresults/staging/c-o2-fp-stripped/app\t%s\tyes\tstrip-all\n" "$BID" >> "$MANIFEST"
package_image "c-o2-fp-stripped" "workloads/Dockerfile.wolfi-glibc" "results/staging/c-o2-fp-stripped/app"

echo "[3/9] c-o2-no-eh-stripped (-O2 -fomit-frame-pointer -fno-asynchronous-unwind-tables -fno-unwind-tables + strip)"
mkdir -p "${STAGING_DIR}/c-o2-no-eh-stripped"
gcc -O2 -fomit-frame-pointer -fno-asynchronous-unwind-tables -fno-unwind-tables \
    -Wl,--build-id=sha1 -Wall -Wextra -Werror \
    "$C_SRC" -o "${STAGING_DIR}/c-o2-no-eh-stripped/app"
BID="$(extract_gnu_build_id "${STAGING_DIR}/c-o2-no-eh-stripped/app")"
strip --strip-all "${STAGING_DIR}/c-o2-no-eh-stripped/app"
printf "c-o2-no-eh-stripped\tc\tglibc-dynamic\tresults/staging/c-o2-no-eh-stripped/app\t%s\tno\tstrip-all+no-eh\n" "$BID" >> "$MANIFEST"
package_image "c-o2-no-eh-stripped" "workloads/Dockerfile.wolfi-glibc" "results/staging/c-o2-no-eh-stripped/app"

AS_HELP="$(as --help 2>&1 || true)"
if grep -q -- "--gsframe-3\|3 == <N>" <<<"$AS_HELP"; then
    echo "[bonus] c-o2-sframe (-O2 -fomit-frame-pointer -Wa,--gsframe-3 + strip, for Phase 5 SFrame comparison)"
    mkdir -p "${STAGING_DIR}/c-o2-sframe"
    gcc -O2 -fomit-frame-pointer -Wa,--gsframe-3 -Wl,--build-id=sha1 -Wall -Wextra -Werror \
        "$C_SRC" -o "${STAGING_DIR}/c-o2-sframe/app"
    BID="$(extract_gnu_build_id "${STAGING_DIR}/c-o2-sframe/app")"
    strip --strip-all "${STAGING_DIR}/c-o2-sframe/app"
    printf "c-o2-sframe\tc\thost-only\tresults/staging/c-o2-sframe/app\t%s\tno\tstrip-all+sframe3\n" "$BID" >> "$MANIFEST"
elif grep -q -- "--gsframe" <<<"$AS_HELP"; then
    echo "[bonus] c-o2-sframe (-O2 -fomit-frame-pointer -Wa,--gsframe + strip)"
    mkdir -p "${STAGING_DIR}/c-o2-sframe"
    gcc -O2 -fomit-frame-pointer -Wa,--gsframe -Wl,--build-id=sha1 -Wall -Wextra -Werror \
        "$C_SRC" -o "${STAGING_DIR}/c-o2-sframe/app"
    BID="$(extract_gnu_build_id "${STAGING_DIR}/c-o2-sframe/app")"
    strip --strip-all "${STAGING_DIR}/c-o2-sframe/app"
    printf "c-o2-sframe\tc\thost-only\tresults/staging/c-o2-sframe/app\t%s\tno\tstrip-all+sframe\n" "$BID" >> "$MANIFEST"
else
    echo "[bonus] skipping c-o2-sframe (host GNU assembler lacks --gsframe)"
fi

# ---------------------------------------------------------------------------
# 2. Rust targets (rustc 1.99, panic=abort, debug=2 in release profile)
# ---------------------------------------------------------------------------
RUST_MANIFEST="${ROOT_DIR}/workloads/rust-app/Cargo.toml"
RUST_BASE_FLAGS="-C link-arg=-Wl,--build-id=sha1"

build_rust_variant() {
    local target="$1"
    local extra_flags="$2"
    local do_split="$3"
    local strip_label="$4"
    local tdir="${STAGING_DIR}/${target}/cargo-target"
    mkdir -p "${STAGING_DIR}/${target}"
    RUSTFLAGS="${RUST_BASE_FLAGS} ${extra_flags}" \
        cargo build --release --manifest-path "$RUST_MANIFEST" --target-dir "$tdir" -q
    cp "${tdir}/release/rust-app" "${STAGING_DIR}/${target}/app"
    rm -rf "$tdir"
    local bid
    if [[ "$do_split" == "yes" ]]; then
        bid="$(split_and_strip "${STAGING_DIR}/${target}/app")"
    else
        bid="$(extract_gnu_build_id "${STAGING_DIR}/${target}/app")"
        strip --strip-all "${STAGING_DIR}/${target}/app"
    fi
    printf "%s\trust\tglibc-dynamic\tresults/staging/%s/app\t%s\t%s\t%s\n" \
        "$target" "$target" "$bid" "$do_split" "$strip_label" >> "$MANIFEST"
    package_image "$target" "workloads/Dockerfile.wolfi-glibc" "results/staging/${target}/app"
}

echo "[4/9] rust-rel-stripped (panic=abort, default unwind tables kept in Rust 1.92+, split debug + strip)"
build_rust_variant "rust-rel-stripped" "" "yes" "strip-all"

echo "[5/9] rust-rel-fp-stripped (-C force-frame-pointers=yes + split debug + strip)"
build_rust_variant "rust-rel-fp-stripped" "-C force-frame-pointers=yes" "yes" "strip-all+fp"

echo "[6/9] rust-rel-no-eh-stripped (-C debuginfo=0 -C force-unwind-tables=no + strip — DevSecOps footgun)"
build_rust_variant "rust-rel-no-eh-stripped" "-C debuginfo=0 -C force-unwind-tables=no" "no" "strip-all+no-eh"

# ---------------------------------------------------------------------------
# 3. Go targets (go 1.27, CGO_ENABLED=0)
# ---------------------------------------------------------------------------
GO_DIR="${ROOT_DIR}/workloads/go-app"
GOCACHE_TMP="$(mktemp -d)"
trap 'rm -rf "$GOCACHE_TMP"' EXIT

echo "[7/9] go-stripped (CGO_ENABLED=0 -ldflags=\"-s -w\" -trimpath — proves .gopclntab leaks & -s breaks uprobes)"
mkdir -p "${STAGING_DIR}/go-stripped"
(cd "$GO_DIR" && GOCACHE="$GOCACHE_TMP" CGO_ENABLED=0 \
    go build -trimpath -ldflags="-s -w" -o "${STAGING_DIR}/go-stripped/app" .)
GO_BID="$(readelf -n "${STAGING_DIR}/go-stripped/app" | awk '/Go BuildID:/ {print $3; exit}' || true)"
printf "go-stripped\tgo\tstatic\tresults/staging/go-stripped/app\t%s\tno\tgo-s-w\n" "${GO_BID:-go-buildid}" >> "$MANIFEST"
package_image "go-stripped" "workloads/Dockerfile.wolfi-static" "results/staging/go-stripped/app"

echo "[8/9] go-split-debug (CGO_ENABLED=0 -ldflags=\"-B gobuildid\" -> objcopy --only-keep-debug -> strip --strip-all)"
mkdir -p "${STAGING_DIR}/go-split-debug"
(cd "$GO_DIR" && GOCACHE="$GOCACHE_TMP" CGO_ENABLED=0 \
    go build -trimpath -ldflags="-B gobuildid" -o "${STAGING_DIR}/go-split-debug/app" .)
BID="$(split_and_strip "${STAGING_DIR}/go-split-debug/app")"
printf "go-split-debug\tgo\tstatic\tresults/staging/go-split-debug/app\t%s\tyes\tsplit+strip-all\n" "$BID" >> "$MANIFEST"
package_image "go-split-debug" "workloads/Dockerfile.wolfi-static" "results/staging/go-split-debug/app"

echo "[9/9] go-unstripped (CGO_ENABLED=0 -ldflags=\"-B gobuildid\" — unstripped baseline)"
mkdir -p "${STAGING_DIR}/go-unstripped"
(cd "$GO_DIR" && GOCACHE="$GOCACHE_TMP" CGO_ENABLED=0 \
    go build -trimpath -ldflags="-B gobuildid" -o "${STAGING_DIR}/go-unstripped/app" .)
BID="$(extract_gnu_build_id "${STAGING_DIR}/go-unstripped/app")"
printf "go-unstripped\tgo\tstatic\tresults/staging/go-unstripped/app\t%s\tno\tunstripped\n" "$BID" >> "$MANIFEST"
package_image "go-unstripped" "workloads/Dockerfile.wolfi-static" "results/staging/go-unstripped/app"

echo "[bonus] go-cgo-stripped (CGO_ENABLED=1 Go FP -> libcgoworker.so -O2 -fomit-frame-pointer .eh_frame)"
CGO_DIR="${ROOT_DIR}/workloads/go-cgo-app"
mkdir -p "${STAGING_DIR}/go-cgo-stripped"
gcc -O2 -g3 -fomit-frame-pointer -fPIC -shared -Wl,--build-id=sha1 \
    -Wall -Wextra -Werror "${CGO_DIR}/clib/cgoworker.c" -o "${STAGING_DIR}/go-cgo-stripped/libcgoworker.so"
LIB_BID="$(split_and_strip "${STAGING_DIR}/go-cgo-stripped/libcgoworker.so")"
cp "${STAGING_DIR}/go-cgo-stripped/libcgoworker.so" "${CGO_DIR}/clib/libcgoworker.so"
(cd "$CGO_DIR" && GOCACHE="$GOCACHE_TMP" CGO_ENABLED=1 \
    go build -trimpath -ldflags="-s -w" -o "${STAGING_DIR}/go-cgo-stripped/app" .)
rm -f "${CGO_DIR}/clib/libcgoworker.so"
printf "go-cgo-stripped\tgo+c\tglibc-dynamic\tresults/staging/go-cgo-stripped/app\t%s\tyes\tgo-s-w+c-strip\n" "$LIB_BID" >> "$MANIFEST"
if [[ "$BUILD_DOCKER" == "1" ]]; then
    docker build -q \
        -f "${ROOT_DIR}/workloads/Dockerfile.wolfi-cgo" \
        --build-arg "BIN_PATH=results/staging/go-cgo-stripped/app" \
        --build-arg "LIB_PATH=results/staging/go-cgo-stripped/libcgoworker.so" \
        -t "unwinding/go-cgo-stripped:latest" \
        "$ROOT_DIR" >/dev/null
    echo "  [docker] built unwinding/go-cgo-stripped:latest"
fi

echo
echo "=== Build Complete ==="
echo "Manifest:     ${MANIFEST}"
echo "Symbol store: ${SYMBOL_STORE} ($(find "$SYMBOL_STORE" -name debuginfo | wc -l) debuginfo files)"
