#!/bin/sh
set -eu
version=$(python3 -c 'import tomllib; print(tomllib.load(open("client/pyproject.toml", "rb"))["project"]["version"])')
arch=$(dpkg --print-architecture)
sh packaging/stage.sh /pkgroot deb
mkdir -p debian /pkgroot/DEBIAN /out /previous
cat > debian/control <<'EOF'
Source: dgp-client
Section: admin
Priority: optional
Maintainer: Kushal Das <mail@kushaldas.in>

Package: dgp-client
Architecture: any
Description: DGP directory CLI and Linux host integration
EOF
native=$(dpkg-shlibdeps -O -eunix/libnss_dgp.so.2 -eunix/pam_dgp.so -eunix/dgp-tpm)
native=${native#shlibs:Depends=}
device=$(dpkg-query -S "$(readlink -f /usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/libtss2-tcti-device.so.0)" | cut -d: -f1)
printf '/etc/dgp/unixd.toml\n' > /pkgroot/DEBIAN/conffiles
install -m 755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm /pkgroot/DEBIAN/
# Release zero is only a disposable upgrade fixture; export release one.
for release in 0 1; do
    cat > /pkgroot/DEBIAN/control <<EOF
Package: dgp-client
Version: $version-$release+$DGP_DISTRO
Section: admin
Priority: optional
Architecture: $arch
Maintainer: Kushal Das <mail@kushaldas.in>
Depends: python3 (>= 3.12), python3-cryptography (>= 41), ca-certificates, policycoreutils, $device, $native
Description: DGP directory CLI and Linux host integration
 Verified HTTPS administration, Unix directory cache, SSH key lookup,
 privileged home tasks, and native NSS, PAM and TPM adapters.
 Uses the distribution's Python and cryptography packages.
EOF
    destination=/out
    if [ "$release" = 0 ]; then destination=/previous; fi
    dpkg-deb --root-owner-group --build /pkgroot "$destination/dgp-client_${version}-${release}+${DGP_DISTRO}_${arch}.deb"
done
