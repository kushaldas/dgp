#!/bin/sh
set -eu
version=$(python3 -c 'import tomllib; print(tomllib.load(open("client/pyproject.toml", "rb"))["project"]["version"])')
abi=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
tpm_runtime=$(rpm -q --whatprovides "$(rpm --eval '%{_libdir}')/libtss2-tcti-device.so.0" --qf '%{NAME}')
sh packaging/stage.sh /pkgroot rpm
mkdir -p /out /previous
for release in 0 1; do
    rpmbuild -bb packaging/dgp-client.spec --define '_topdir /rpmbuild' \
        --define "dgp_version $version" --define "dgp_release $release" --define "python_abi $abi" \
        --define "tpm_runtime $tpm_runtime"
    destination=/out
    if [ "$release" = 0 ]; then destination=/previous; fi
    mv /rpmbuild/RPMS/*/*.rpm "$destination/"
done
