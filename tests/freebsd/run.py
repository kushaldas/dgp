"""Boot and test native FreeBSD entirely inside the disposable Docker runner.

Cache only the checked base image and provisioned build environment. Every test
run uses a fresh overlay, private guest SSH, and no host-published VM ports.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time

ROOT = Path('/vm')
BASE_URL = 'https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/amd64/Latest/'
IMAGE = 'FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz'
CHECKSUM = 'e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f'
SSH = ['ssh', '-i', '/vm/id_ed25519', '-p', '2222', '-o', 'BatchMode=yes',
       '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=accept-new',
       '-o', 'UserKnownHostsFile=/vm/known_hosts', 'root@127.0.0.1']


def command(args, **kwargs):
    """Keep every command in the runner or guest, and propagate failed checks."""
    return subprocess.run(args, check=True, **kwargs)


def ssh(script, **kwargs):
    """Static test scripts only; no password or token is placed in command text."""
    return command(SSH + [script], **kwargs)


def copy_tree():
    """Transfer the current snapshot, not an installed client from a cached VM."""
    ssh('mkdir -p /opt/dgp /var/run/dgp-test')
    packed = subprocess.Popen(['tar', '-C', '/source', '-cf', '-', 'client', 'unix',
                               'tests/freebsd', 'tests/unix-distros/pam_probe.c',
                               'pyproject.toml', 'uv.lock'], stdout=subprocess.PIPE)
    try:
        ssh('tar -C /opt/dgp -xf -', stdin=packed.stdout)
    finally:
        packed.stdout.close()
    if packed.wait() != 0:
        raise RuntimeError('Cannot transfer source snapshot')


def seed():
    """Only a generated private key can administer this isolated test guest."""
    if not (ROOT / 'id_ed25519').exists():
        command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', '/vm/id_ed25519'])
    directory = ROOT / 'seed'
    directory.mkdir(exist_ok=True)
    (directory / 'meta-data').write_text('instance-id: dgp-freebsd-test\nlocal-hostname: dgp-freebsd-test\n')
    files = [
        {'path': '/etc/dgp-test-authorized-keys', 'permissions': '0600',
         'content': (ROOT / 'id_ed25519.pub').read_text()},
        {'path': '/etc/ssh/sshd_config', 'permissions': '0600', 'content':
         'PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nAuthorizedKeysFile /etc/dgp-test-authorized-keys\n'},
    ]
    for service in ('firstboot_freebsd_update', 'firstboot_pkgs', 'firstboot_pkg_upgrade'):
        files.append({'path': '/etc/rc.conf.d/' + service, 'content': service + '_enable="NO"\n'})
    files.append({'path': '/etc/rc.conf.d/sshd', 'content': 'sshd_enable="YES"\n'})
    (directory / 'user-data').write_text('#cloud-config\n' + json.dumps({'users': [], 'ssh_pwauth': False, 'write_files': files}))
    command(['xorriso', '-as', 'mkisofs', '-quiet', '-V', 'cidata', '-o', '/vm/seed.iso', str(directory)])


def boot(image):
    """KVM runs the native kernel; logs remain in the test cache for diagnosis."""
    process = subprocess.Popen(['qemu-system-x86_64', '-enable-kvm', '-cpu', 'host',
        '-m', '2048', '-smp', '2', '-drive', f'file={image},if=virtio,format=qcow2',
        '-cdrom', '/vm/seed.iso', '-netdev', 'user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22',
        '-device', 'virtio-net-pci,netdev=net0', '-display', 'none', '-serial', 'file:/vm/console.log'])
    # Fresh overlays have fresh SSH host keys; this port exists only in our runner.
    (ROOT / 'known_hosts').unlink(missing_ok=True)
    try:
        for _ in range(450):
            if process.poll() is not None:
                raise RuntimeError('FreeBSD stopped during boot')
            ready = subprocess.run(SSH + ['uname -a'], capture_output=True, text=True)
            if ready.returncode == 0:
                print(ready.stdout.strip(), flush=True)
                return process
            time.sleep(2)
        raise RuntimeError('FreeBSD boot timed out; inspect /vm/console.log')
    except BaseException:
        process.terminate()
        process.wait(timeout=30)
        raise


def stop(process):
    """Flush the guest filesystem before reusing a provisioned base."""
    subprocess.run(SSH + ['shutdown -p now'], capture_output=True)
    try:
        process.wait(timeout=45)
    except subprocess.TimeoutExpired:
        process.terminate()
        process.wait(timeout=10)
        raise RuntimeError('Guest did not shut down cleanly')


def overlay(path, parent):
    """Only scratch overlays are replaced; the input and prepared bases stay read-only."""
    path.unlink(missing_ok=True)
    command(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(parent), str(path)])
    command(['qemu-img', 'resize', str(path), '16G'])


def main():
    """Prepare cached tooling, then verify the current source in a fresh guest."""
    ROOT.mkdir(exist_ok=True)
    # Prevent two runners from mutating the shared preparation cache concurrently.
    import fcntl
    with (ROOT / 'lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        base = ROOT / 'base-15.1.qcow2'
        if not base.exists():
            archive = ROOT / IMAGE
            command(['curl', '-fL', '--retry', '3', '--max-time', '900', '-o', str(archive), BASE_URL + IMAGE])
            with archive.open('rb') as stream:
                actual = hashlib.file_digest(stream, 'sha256').hexdigest()
            if actual != CHECKSUM:
                raise RuntimeError('FreeBSD image checksum mismatch')
            command(['xz', '-T2', '-d', str(archive)])
            archive.with_suffix('').rename(base)
        seed()
        revision = hashlib.sha256(Path('/runner/bootstrap.sh').read_bytes() +
                                  Path('/source/uv.lock').read_bytes() +
                                  Path('/source/client/pyproject.toml').read_bytes()).hexdigest()[:16]
        prepared = ROOT / ('prepared-' + revision + '.qcow2')
        scratch = ROOT / 'test.qcow2'
        if not prepared.exists():
            overlay(scratch, base)
            process = boot(scratch)
            try:
                copy_tree()
                ssh('DGP_FREEBSD_PREPARE_ONLY=1 sh /opt/dgp/tests/freebsd/bootstrap.sh')
            finally:
                stop(process)
            scratch.rename(prepared)
        overlay(scratch, prepared)
        process = boot(scratch)
        try:
            copy_tree()
            # app's DNS identity is retained for HTTPS validation inside the guest.
            address = socket.gethostbyname('app')
            ssh('cat >> /etc/hosts', input=(address + ' app\n').encode())
            for name in ('ca.crt', 'bootstrap-token'):
                ssh('umask 077; cat > /var/run/dgp-test/' + name, input=(Path('/run/dgp') / name).read_bytes())
            ssh('sh /opt/dgp/tests/freebsd/bootstrap.sh')
            ssh('DGP_TEST_URL=https://app:8443 /usr/local/libexec/dgp/bin/python /opt/dgp/tests/freebsd/smoke.py')
        finally:
            stop(process)
        scratch.unlink()


if __name__ == '__main__':
    main()
