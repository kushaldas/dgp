#!/bin/sh
# Called only in a distribution builder; stage files without changing the host.
set -eu
root=$1
format=$2
make -C unix
/usr/bin/python3 -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir /wheels ./client
if [ "$format" = deb ]; then
    pythonlib=/usr/lib/python3/dist-packages
    libdir=/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)
else
    pythonlib=$(/usr/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("purelib", scheme="posix_prefix", vars={"base":"/usr", "platbase":"/usr"}))')
    libdir=$(rpm --eval '%{_libdir}')
fi
# Fedora's merged bin/sbin can resolve bare python3 through /usr/sbin. Use the
# canonical packaged path so generated shebangs have a satisfiable RPM dependency.
/usr/bin/python3 -m pip install --no-deps --no-index --no-compile --target "$root$pythonlib" /wheels/*.whl
install -d "$root/usr/bin" "$root$libdir/security" "$root/usr/libexec" \
    "$root/usr/lib/systemd/system" "$root/etc/dgp" "$root/usr/share/doc/dgp-client/pam"
mv "$root$pythonlib/bin/"* "$root/usr/bin/"
rmdir "$root$pythonlib/bin"
install -m 755 unix/libnss_dgp.so.2 "$root$libdir/"
install -m 755 unix/pam_dgp.so "$root$libdir/security/"
install -m 755 unix/dgp-tpm "$root/usr/libexec/"
for unit in unix/dgp-unixd*.service; do
    sed 's@/usr/local/bin/@/usr/bin/@g' "$unit" > "$root/usr/lib/systemd/system/$(basename "$unit")"
done
sed 's@# tpm_helper_path = "/usr/local/libexec/dgp-tpm"@tpm_helper_path = "/usr/libexec/dgp-tpm"@' \
    unix/unixd.example.toml > "$root/etc/dgp/unixd.toml"
chmod 640 "$root/etc/dgp/unixd.toml"
install -m 644 unix/pam/debian-service unix/pam/redhat-service "$root/usr/share/doc/dgp-client/pam/"
install -m 644 packaging/README.rst "$root/usr/share/doc/dgp-client/"
