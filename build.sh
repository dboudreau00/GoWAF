#!/bin/sh
# Builds GoWAF for Linux. Needs Go, or Docker if Go is not installed.
#
#   ./build.sh            a static binary for this machine, in bin/
#   ./build.sh release    archives for x86-64 and ARM64 with checksums, in dist/
#
# VERSION=1.2.3 sets the version. By default it comes from the git tag.
set -eu
cd "$(dirname "$0")"

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
VERSION=${VERSION#v}
NAME=gowafyourself

if ! command -v go >/dev/null 2>&1; then
    command -v docker >/dev/null 2>&1 || { echo "Install Go (https://go.dev/dl) or Docker first." >&2; exit 1; }
    echo "Go is not installed, building in a container"
    exec docker run --rm -v "$PWD:/src" -w /src -e VERSION="$VERSION" -e OWNER="$(id -u):$(id -g)" golang:1.27 \
        sh -c './build.sh "$@"; code=$?; chown -R "$OWNER" bin dist 2>/dev/null; exit $code' sh "$@"
fi

compile() { # compile <arch> <output>
    CGO_ENABLED=0 GOOS=linux GOARCH=$1 go build -trimpath -buildvcs=false \
        -ldflags "-s -w -X main.version=$VERSION" -o "$2" "./cmd/$NAME"
}

licenses() { # the licenses of everything compiled into the binary
    echo "GoWAF contains the following software."
    printf '\n======== The Go standard library\n\n'
    cat "$(go env GOROOT)/LICENSE"
    GOOS=linux go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' "./cmd/$NAME" |
        sort -u | while IFS='|' read -r path version dir; do
        [ -n "$path" ] || continue
        found=$(find "$dir" -maxdepth 1 -type f \( -iname 'LICEN[CS]E*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) | sort)
        [ -n "$found" ] || { echo "no license file in $path" >&2; exit 1; }
        printf '\n======== %s %s\n\n' "$path" "$version"
        echo "$found" | while read -r file; do cat "$file"; echo; done
    done
}

case ${1:-} in
"")
    compile "$(go env GOARCH)" "bin/$NAME"
    echo "bin/$NAME $VERSION"
    ;;
release)
    mkdir -p dist
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    licenses >"$stage/THIRD_PARTY_LICENSES.txt"
    archives=
    for arch in amd64 arm64; do
        dir=$NAME-$VERSION-linux-$arch
        mkdir -p "$stage/$dir/bin"
        compile "$arch" "$stage/$dir/bin/$NAME"
        cp -R README.md LICENSE SECURITY.md config.example.json rules deploy docs "$stage/THIRD_PARTY_LICENSES.txt" "$stage/$dir/"
        # Fixed owner, order and time, so the same source gives the same archive.
        tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH:-0}" \
            --mode='u+rwX,go+rX,go-w' -cf - "$dir" | gzip -9n >"dist/$dir.tar.gz"
        archives="$archives $dir.tar.gz"
        echo "dist/$dir.tar.gz"
    done
    # shellcheck disable=SC2086
    (cd dist && sha256sum $archives >SHA256SUMS)
    cat dist/SHA256SUMS
    ;;
*)
    echo "usage: ./build.sh [release]" >&2
    exit 2
    ;;
esac
