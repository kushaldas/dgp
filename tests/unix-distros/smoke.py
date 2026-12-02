"""Exercise native NSS, distro PAM and home tasks against the real TLS directory."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from uuid import uuid4
import cryptography

from dgp_client import ApiError, Client
from dgp_unix import Handler, Provider, Server
from dgp_unix_home import Homes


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
    distro=os.environ['DGP_TEST_DISTRO'];results=[]
    assert sys.executable == '/usr/bin/python3'
    assert str(Path(cryptography.__file__)).startswith('/usr/lib')
    api=Client(os.environ['DGP_TEST_URL'],'/run/dgp/ca.crt',Path('/run/dgp/bootstrap-token').read_text().strip())
    # Execute installed entrypoints using OS Python, including real TLS/JSON I/O.
    for tool in ['dgpctl', 'dgp-unixd', 'dgp-unixd-tasks', 'dgp-authorized-keys', 'dgp-mail-sender']:
        command(tool, '--help')
    cli_env=dict(os.environ, DGP_URL=os.environ['DGP_TEST_URL'], DGP_CA='/run/dgp/ca.crt',
                 DGP_API_TOKEN=Path('/run/dgp/bootstrap-token').read_text().strip(), DGP_OUTPUT='json',
                 DGP_SESSION_DIR='/tmp/dgp-cli-state')
    schema=subprocess.run(['dgpctl','system','download-schema'], env=cli_env,
                          capture_output=True, text=True, timeout=30)
    assert schema.returncode == 0, schema.stderr
    assert json.loads(schema.stdout)['openapi'] == '3.1.0'
    results.append('system-python-cli-and-verified-https')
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
    root=Path('/run/dgp-host-test');root.mkdir(mode=0o755)
    # /run/dgp contains read-only TLS fixtures, so native adapters are compiled
    # with a test-only socket below a separate writable runtime directory.
    socket=str(root/'unixd.sock');tasks=str(root/'tasks.sock')
    config={'uri':os.environ['DGP_TEST_URL'],'ca_path':'/run/dgp/ca.crt',
            'cache_path':'/var/cache/dgp-host-test','hsm_type':'soft','cache_timeout':0,'offline_timeout':300,
            'socket_path':socket,'tasks_socket_path':tasks,'tasks_state_path':'/var/lib/dgp-host-test',
            'home_prefix':'/home/dgp-host-test','home_attr':'uuid','home_alias':'name','home_strategy':'symlink',
            'provider':{'pam_allowed_login_groups':[group['name']]}}
    Path('/etc/skel/dgp-test-marker').write_text('trusted skeleton\n')
    provider=Provider(config)
    nss=Path('/etc/nsswitch.conf')
    original=nss.read_text()
    nss.write_text(re.sub(r'^(passwd|group):.*$',r'\1: dgp files',original,flags=re.MULTILINE))
    pam=Path('/etc/pam.d/dgp-host-test')
    pam.write_text(Path('/opt/dgp/pam/'+('debian-service' if distro in ('ubuntu','debian') else 'redhat-service')).read_text())
    local='dgp_local';local_password='Cedar-lantern-lilac-acorn-'+uuid4().hex
    command('useradd','-m','-s','/bin/sh',local)
    command('chpasswd',input=local+':'+local_password+'\n')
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
        assert command('getent','passwd','root').startswith('root:x:0:0:')
        results.append('native-nss-name-id-and-supplementary-groups')
        probe(user['name'],password)
        home=Path(entry[5]);backing=Path(config['home_prefix'])/user['uuid']
        assert home.is_symlink() and home.resolve()==backing
        assert (home/'dgp-test-marker').read_text()=='trusted skeleton\n'
        assert backing.stat().st_uid==user['gidnumber'] and backing.stat().st_gid==user['gidnumber']
        results.append('directory-pam-and-privileged-home-session')
        probe(local,local_password)
        probe(local,'incorrect',success=False)
        command('chage','-E','1',local)
        probe(local,local_password,'account',success=False)
        command('chage','-E','-1',local)
        probe(local,local_password)
        results.append('local-pam-password-and-shadow-expiry')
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
        try:command('useradd','-m','-s','/bin/sh',user['name'])
        finally:nss.write_text(configured)
        command('chpasswd',input=user['name']+':'+local_password+'\n')
        assert command('getent','passwd',user['name']).split(':')[2]!=str(user['gidnumber'])
        probe(user['name'],local_password)
        probe(user['name'],password,success=False)
        results.append('local-name-collision-precedence')
    print(json.dumps({'distribution':distro,'python':sys.version.split()[0],
                      'cryptography':cryptography.__version__,'passed':results}))


if __name__=='__main__':main()
