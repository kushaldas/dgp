"""Native FreeBSD NSS/OpenPAM, local expiry, peer credentials and real homes."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from uuid import uuid4

from dgp_client import ApiError, Client
from dgp_unix import Handler, Provider, Server
from dgp_unix_home import Homes, publish_home


def command(*args,input=None,success=True):
    """Assert an actual OS command without including stdin secrets in errors."""
    result=subprocess.run(args,input=input,text=True,capture_output=True,timeout=30)
    assert (result.returncode==0)==success,(args,result.returncode,result.stdout,result.stderr)
    return result.stdout.strip()


@contextmanager
def daemon(path,provider,mode):
    """Use the production peer-credential handler on real Unix sockets."""
    with Server(path,Handler) as server:
        server.provider=provider
        os.chmod(path,mode)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:yield
        finally:server.shutdown();worker.join(timeout=5)
    Path(path).unlink()


def main():
    """Keep every OS/account/PAM mutation inside this disposable client container."""
    distro='freebsd';results=[]
    api=Client(os.environ['DGP_TEST_URL'],'/var/run/dgp-test/ca.crt',Path('/var/run/dgp-test/bootstrap-token').read_text().strip())
    user=api.request('POST','/api/v1/persons',{'name':'host_'+uuid4().hex[:20],'display_name':'Native host test'})
    group=api.request('POST','/api/v1/groups',{'name':'host_group_'+uuid4().hex[:20]})
    for value in (user,group):
        # Distinct bounded IDs also permit rerunning the client against the same DB.
        for attempt in range(10):
            try:
                value['gidnumber']=api.request('PUT','/api/v1/entries/'+value['uuid']+'/posix',{'revision':0,'gidnumber':10000000+(uuid4().int%100000000)})['gidnumber']
                break
            except ApiError as error:
                if error.status!=409 or attempt==9:raise
    def membership(allowed):
        current=api.request('GET','/api/v1/groups/'+group['uuid'])
        api.request('PUT','/api/v1/groups/'+group['uuid']+'/members?revision='+str(current['revision']),{'members':[user['uuid']] if allowed else []})
    membership(True)
    password='Cobalt-marigold-walnut-orbit-'+uuid4().hex
    api.request('PUT','/api/v1/entries/'+user['uuid']+'/unix-password',{'password':password})
    root=Path('/var/run/dgp');root.mkdir(mode=0o755)
    Path('/home').mkdir(mode=0o755,exist_ok=True)
    # /run/dgp contains read-only TLS fixtures, so native adapters are compiled
    # with a test-only socket below a separate writable runtime directory.
    socket=str(root/'unixd.sock');tasks=str(root/'unixd-tasks.sock')
    config={'uri':os.environ['DGP_TEST_URL'],'ca_path':'/var/run/dgp-test/ca.crt',
            'cache_path':'/var/db/dgp-host-test','hsm_type':'soft','cache_timeout':0,'offline_timeout':300,
            'socket_path':socket,'tasks_socket_path':tasks,'tasks_state_path':'/var/db/dgp-host-test',
            'home_prefix':'/home/dgp-host-test','home_attr':'uuid','home_alias':'name','home_strategy':'symlink',
            'provider':{'pam_allowed_login_groups':[group['name']]}}
    Path('/etc/skel').mkdir(exist_ok=True)
    Path('/etc/skel/dgp-test-marker').write_text('trusted skeleton\n')
    provider=Provider(config)
    nss=Path('/etc/nsswitch.conf')
    original=nss.read_text()
    nss.write_text(re.sub(r'^(passwd|group):.*$',r'\1: dgp files',original,flags=re.MULTILINE))
    pam=Path('/etc/pam.d/dgp-host-test')
    pam.write_text(Path('/opt/dgp/unix/pam/freebsd-service').read_text())
    local='dgp_local';local_password='Cedar-lantern-lilac-acorn-'+uuid4().hex
    command('pw','useradd',local,'-m','-s','/bin/sh')
    command('pw','usermod',local,'-h','0',input=local_password+'\n')
    command('pw','groupadd','dgp_local_group','-M',local)
    def probe(name,secret,mode='full',success=True):
        return command('/usr/local/bin/dgp-pam-probe','dgp-host-test',name,mode,input=secret+'\n',success=success)
    with ExitStack() as stack:
        stack.enter_context(daemon(socket,provider,0o666))
        stack.enter_context(daemon(tasks,Homes(config),0o600))
        entry=command('getent','passwd',user['name']).split(':')
        assert entry[0]==user['name'] and int(entry[2])==user['gidnumber'] and entry[2]==entry[3]
        assert command('getent','passwd',str(user['gidnumber'])).split(':')[0]==user['name']
        assert user['name'] in command('getent','group',group['name'])
        assert str(group['gidnumber']) in command('id','-G',user['name']).split()
        assert command('getent','passwd','root').split(':')[2:4]==['0','0']
        command('/usr/local/bin/dgp-nss-probe', user['name'], str(group['gidnumber']))
        results.append('native-nss-name-id-groups-buffer-retry-enumeration')
        probe(user['name'],password)
        home=Path(entry[5]);backing=Path(config['home_prefix'])/user['uuid']
        assert home.is_symlink() and home.resolve()==backing
        assert (home/'dgp-test-marker').read_text()=='trusted skeleton\n'
        assert backing.stat().st_uid==user['gidnumber'] and backing.stat().st_gid==user['gidnumber']
        results.append('directory-pam-and-privileged-home-session')
        probe(local,local_password)
        assert 'dgp_local_group' in command('id','-Gn',local).split()
        probe(local,'incorrect',success=False)
        command('pw','usermod',local,'-e','1')
        probe(local,local_password,'account',success=False)
        command('pw','usermod',local,'-e','0')
        probe(local,local_password)
        results.append('local-pam-password-and-native-passwd-expiry')
        membership(False)
        probe(user['name'],password,'account',success=False)
        membership(True)
        probe(user['name'],password)
        probe('unknown_'+uuid4().hex,'unused','account',success=False)
        probe(user['name'],'incorrect',success=False)
        api.request('POST','/api/v1/persons/'+user['uuid']+'/softlock-reset')
        probe(user['name'],password)
        results.append('directory-denial-cannot-fall-through-local-stack')
        # The real native modules still talk to unixd; only its HTTP transport is
        # made unavailable, preserving the actual encrypted cache and PAM paths.
        real=provider.client.request
        def offline(*args,**kwargs):raise ApiError('simulated transport outage')
        provider.client.request=offline
        probe(user['name'],password)
        probe(local,local_password)
        provider.offline_timeout=0
        probe(user['name'],password,success=False)
        probe(local,local_password)
        provider.client.request=real;provider.offline_timeout=300
        results.append('bounded-offline-directory-login-and-local-fallback')
        # A colliding local identity wins even when the directory has a valid
        # password and cached records. Create it using files-only NSS, then restore.
        configured=nss.read_text();nss.write_text(re.sub(r'^(passwd|group):.*$',r'\1: files',configured,flags=re.MULTILINE))
        try:command('pw','useradd',user['name'],'-m','-s','/bin/sh')
        finally:nss.write_text(configured)
        command('pw','usermod',user['name'],'-h','0',input=local_password+'\n')
        assert command('getent','passwd',user['name']).split(':')[2]!=str(user['gidnumber'])
        probe(user['name'],local_password)
        probe(user['name'],password,success=False)
        results.append('local-name-collision-precedence')
        # Public socket peers may resolve names, but cannot forge privileged UID.
        code = "import sys; from dgp_unix import request_socket; from dgp_client import ApiError;\ntry: request_socket('/var/run/dgp/unixd.sock', {'command':'authorize','name':'root','uid':0})\nexcept ApiError as e: sys.exit(0 if e.status == 403 else 2)\nelse: sys.exit(3)"
        command('su','-m',local,'-c',__import__('shlex').join([sys.executable,'-c',code]))
        results.append('kernel-peer-credentials-reject-nonroot-authorization')
        # Exercise actual nullfs, repeat-session idempotence and collision refusal.
        mounted = {**config, 'home_prefix':'/u/dgp-test', 'home_mount_prefix':'/mnt/dgp-test',
                   'home_strategy':'bind','tasks_state_path':'/var/db/dgp-nullfs-test'}
        identity = {'uuid':str(uuid4()), 'name':'nullfs_user', 'gidnumber':user['gidnumber']}
        homes=Homes(mounted);homes.prepare(identity);homes.prepare(identity)
        assert (Path('/mnt/dgp-test/nullfs_user')/'dgp-test-marker').read_text()=='trusted skeleton\n'
        assert 'nullfs' in command('mount','-p')
        backing=Path('/u/dgp-test')/identity['uuid'];previous=backing.with_name(backing.name+'.old')
        backing.rename(previous);backing.mkdir(mode=0o700)
        os.chown(backing,identity['gidnumber'],identity['gidnumber'])
        try: homes.prepare(identity)
        except ApiError: pass
        else: raise AssertionError('Stale nullfs backing inode accepted')
        command('umount','/mnt/dgp-test/nullfs_user')
        backing.rmdir();previous.rename(backing)
        conflict=Path('/mnt/dgp-test/conflict');conflict.symlink_to('/root')
        try: homes.prepare({**identity,'name':'conflict'})
        except ApiError: pass
        else: raise AssertionError('Conflicting home symlink accepted')
        results.append('real-nullfs-repeat-session-stale-inode-and-symlink-refusal')
        publication=Path('/var/db/dgp-publish-test');publication.mkdir(mode=0o700)
        (publication/'staging').mkdir();(publication/'existing').mkdir()
        original=(publication/'existing').stat().st_ino
        descriptor=os.open(publication,os.O_RDONLY|os.O_DIRECTORY)
        try:
            try:publish_home(descriptor,'staging','existing')
            except FileExistsError:pass
            else:raise AssertionError('Existing home publication destination replaced')
            assert (publication/'existing').stat().st_ino==original
            assert (publication/'staging').is_dir()
        finally:os.close(descriptor)
        results.append('home-publication-preserves-an-existing-destination')
    # With unixd absent, only real local accounts reach native password/expiry.
    probe(local,local_password)
    command('pw','usermod',local,'-e','1')
    probe(local,local_password,'account',success=False)
    command('pw','usermod',local,'-e','0')
    results.append('daemon-down-local-password-and-expiry')
    # Start/restart the installed rc.d services with the production entrypoints.
    import time
    Path('/usr/local/etc/dgp').mkdir(exist_ok=True)
    lines=[]
    for key,value in config.items():
        if key!='provider':lines.append(key+' = '+json.dumps(value))
    lines += ['[provider]', 'pam_allowed_login_groups = '+json.dumps([group['name']])]
    Path('/usr/local/etc/dgp/unixd.toml').write_text('\n'.join(lines)+'\n')
    command('service','dgp_unixd_tasks','onestart')
    command('service','dgp_unixd','onestart')
    for attempt in range(50):
        try:
            command('/usr/local/libexec/dgp/bin/dgp-unixd','--config','/usr/local/etc/dgp/unixd.toml','status')
            break
        except AssertionError:time.sleep(.2)
    else:raise AssertionError('rc.d services did not become ready')
    command('service','dgp_unixd','onerestart')
    for attempt in range(50):
        try:
            command('/usr/local/libexec/dgp/bin/dgp-unixd','--config','/usr/local/etc/dgp/unixd.toml','status')
            break
        except AssertionError:time.sleep(.2)
    else:raise AssertionError('rc.d restart did not recover')
    command('service','dgp_unixd','onestop')
    command('service','dgp_unixd_tasks','onestop')
    results.append('rc-d-start-health-restart-stop')
    print(json.dumps({'distribution':distro,'python':sys.version.split()[0],'passed':results}))


if __name__=='__main__':main()
