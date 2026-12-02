#!/bin/sh
# BuildKit exports only validated artifacts, owned by the invoking host user.
set -eu
cd "$(dirname "$0")/.."
format=$1
distro=$2
unsupported() {
    echo 'Use deb {debian13+,ubuntu24.04+} or rpm {fedora44+,almalinux10+}.' >&2
    exit 2
}
major_at_least() {
    case "$1" in ''|*[!0-9]*) unsupported ;; esac
    [ "$1" -ge "$2" ] || unsupported
}
case "$format:$distro" in
    deb:debian*) version=${distro#debian}; major_at_least "$version" 13; base=debian:$version ;;
    deb:ubuntu[0-9][0-9].[0-9][0-9])
        version=${distro#ubuntu}
        major=${version%%.*}
        minor=${version#*.}
        major_at_least "$major" 24
        if [ "$major" -eq 24 ] && [ "$minor" -lt 4 ]; then unsupported; fi
        base=ubuntu:$version ;;
    rpm:fedora*) version=${distro#fedora}; major_at_least "$version" 44; base=fedora:$version ;;
    rpm:almalinux*) version=${distro#almalinux}; major_at_least "$version" 10; base=almalinux:$version ;;
    *) unsupported ;;
esac
docker build --file "packaging/Dockerfile.$format" \
    --build-arg "BASE_IMAGE=$base" --build-arg "DGP_DISTRO=$distro" \
    --target packages --output "type=local,dest=dist/$distro" .
