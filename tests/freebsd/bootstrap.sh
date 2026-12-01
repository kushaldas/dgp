#!/bin/sh
# Run only in the disposable FreeBSD guest, orchestrated by a Docker container.
set -eu
export ASSUME_ALWAYS_YES=yes
if [ ! -x /opt/python315/bin/python3.15 ]; then
    pkg install -y json-c gmake pkgconf libffi sqlite3 openssl rust uv
    # FreeBSD package branches can lag stable Python. Build the pinned stable source.
    mkdir -p /opt/python-source
    cd /opt/python-source
    fetch -o Python-3.15.2.tar.xz https://www.python.org/ftp/python/3.15.2/Python-3.15.2.tar.xz
    test "$(sha256 -q Python-3.15.2.tar.xz)" = 8b5536d280142ecf6cdfe15d12a21ba1c65e300bbf7b28a8d0cdb849575797de
    tar -xf Python-3.15.2.tar.xz
    cd Python-3.15.2
    CPPFLAGS=-I/usr/local/include LDFLAGS=-L/usr/local/lib ./configure --prefix=/opt/python315 --with-openssl=/usr/local --without-ensurepip
    gmake -j2
    gmake install
fi
export UV_PYTHON=/opt/python315/bin/python3.15
/opt/python315/bin/python3.15 --version
uv venv --clear --python /opt/python315/bin/python3.15 /usr/local/libexec/dgp
uv export --directory /opt/dgp --locked --no-hashes --no-emit-project --format requirements-txt --output-file /tmp/dgp-constraints.txt
CARGO_BUILD_JOBS=1 uv pip install --reinstall-package dgp-client --python /usr/local/libexec/dgp/bin/python --constraint /tmp/dgp-constraints.txt '/opt/dgp/client[unix]'
# Verify that a cached local wheel cannot hide changes to the current snapshot.
/usr/local/libexec/dgp/bin/python - <<'CHECK'
import importlib.util
from pathlib import Path
for source in Path('/opt/dgp/client').glob('*.py'):
    installed = Path(importlib.util.find_spec(source.stem).origin)
    if installed.read_bytes() != source.read_bytes():
        raise SystemExit('Installed client differs from source: ' + source.name)
print('Installed client matches the current source snapshot')
CHECK
if [ "${DGP_FREEBSD_PREPARE_ONLY:-0}" = 1 ]; then exit 0; fi
gmake -C /opt/dgp/unix -f Makefile.freebsd clean install
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong /opt/dgp/tests/unix-distros/pam_probe.c -lpam -o /usr/local/bin/dgp-pam-probe
install -m 0555 /opt/dgp/unix/rc.d/dgp_unixd /opt/dgp/unix/rc.d/dgp_unixd_tasks /usr/local/etc/rc.d/
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong /opt/dgp/tests/freebsd/nss_probe.c -o /usr/local/bin/dgp-nss-probe
