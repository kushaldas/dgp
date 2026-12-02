#!/bin/sh
# All account/service/package mutations are confined to a fresh Docker stage.
set -eu
format=$1
# Resolve runtime dependencies first so their initial OS configuration files do
# not look like login-policy changes made by dgp-client itself.
if [ "$format" = deb ]; then
    DEBIAN_FRONTEND=noninteractive apt-get satisfy -y --no-install-recommends "$(dpkg-deb -f /previous/*.deb Depends)"
else
    rpm -qpR /previous/*.rpm | sed '/^rpmlib(/d; /^config(dgp-client)/d' | xargs -d '\n' dnf install -y
fi
if [ ! -f /etc/nsswitch.conf ]; then
    printf 'passwd: files\ngroup: files\nhosts: files dns\n' > /etc/nsswitch.conf
fi
mkdir -p /etc/pam.d
sha256sum /etc/nsswitch.conf > /tmp/nss-before
find /etc/pam.d -type f -exec sha256sum {} + | sort > /tmp/pam-before
if [ "$format" = deb ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends /previous/*.deb
    test "$(dpkg-query -W -f='${Maintainer}' dgp-client)" = 'Kushal Das <mail@kushaldas.in>'
else
    dnf install -y /previous/*.rpm
    test "$(rpm -q --qf '%{PACKAGER}' dgp-client)" = 'Kushal Das <mail@kushaldas.in>'
fi
/usr/bin/python3 /checks/smoke.py
printf '\n# Local administrator settings must survive upgrade and removal.\n' >> /etc/dgp/unixd.toml
sha256sum /etc/dgp/unixd.toml > /tmp/config-before
mkdir -p /var/lib/dgp-unixd /var/lib/dgp-unixd-tasks /home/dgp-package-test
chmod 700 /var/lib/dgp-unixd /var/lib/dgp-unixd-tasks
for directory in /var/lib/dgp-unixd /var/lib/dgp-unixd-tasks /home/dgp-package-test; do
    printf 'Administrator-owned state\n' > "$directory/retained-state"
done
sha256sum /var/lib/dgp-unixd/retained-state /var/lib/dgp-unixd-tasks/retained-state /home/dgp-package-test/retained-state > /tmp/state-before
if [ "$format" = deb ]; then
    dpkg --force-confold -i /out/*.deb
    dpkg-query -W -f='${Version}\n' dgp-client | grep -- '-1+'
else
    dnf upgrade -y /out/*.rpm
    rpm -q --qf '%{RELEASE}\n' dgp-client | grep '^1'
fi
sha256sum -c /tmp/config-before
/usr/bin/python3 /checks/smoke.py
if [ "$format" = deb ]; then
    dpkg --remove dgp-client
    sha256sum -c /tmp/config-before
    dpkg --purge dgp-client
    test ! -e /etc/dgp/unixd.toml
else
    rpm -e dgp-client
    test -f /etc/dgp/unixd.toml.rpmsave
    sed 's@/etc/dgp/unixd.toml$@/etc/dgp/unixd.toml.rpmsave@' /tmp/config-before | sha256sum -c -
fi
test ! -e /usr/bin/dgpctl
test ! -e /usr/lib/systemd/system/dgp-unixd.service
sha256sum -c /tmp/state-before
sha256sum -c /tmp/nss-before
find /etc/pam.d -type f -exec sha256sum {} + | sort > /tmp/pam-after
python3 -c 'from pathlib import Path; assert Path("/tmp/pam-before").read_bytes() == Path("/tmp/pam-after").read_bytes()'
echo 'Package install, system-Python runtime, upgrade, config preservation and removal passed.'
