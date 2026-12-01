"""Private local preprocessing and real, bounded, role-checked digest imports."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

from test_cli import run_cli
from test_auth import enroll, login, grant


def offline_cli(directory, *arguments, expected=0, input_data=None):
    env = {key:value for key,value in os.environ.items() if not key.startswith('DGP_')}
    env.update(DGP_SYSTEM_CONFIG=str(directory/'missing-system'), DGP_CLIENT_CONFIG=str(directory/'missing-user'), DGP_SESSION_DIR=str(directory/'sessions'))
    result = subprocess.run([sys.executable, '/tests/client/dgpctl.py', '-o', 'json', 'system', 'badlist', *arguments],
                            env=env, input=input_data, capture_output=True, text=True, timeout=15)
    assert result.returncode == expected, result.stderr
    assert not (directory/'sessions').exists()
    return result


def test_cli_badlist_offline_prepare_is_private_exact_and_exclusive(tmp_path):
    words = [' leading and trailing spaces ', 'Svenska lösenord blåbär', 'duplicate', 'duplicate']
    source = tmp_path/'words'; source.write_text('\r\n'.join(words)+'\r\n\r\n')
    output = tmp_path/'digests'
    result = offline_cli(tmp_path,'prepare',str(source),str(output))
    assert json.loads(result.stdout)['digests']==4 and json.loads(result.stdout)['blank_lines']==1
    assert output.stat().st_mode & 0o777==0o600
    assert output.read_text().splitlines()==[hashlib.sha256(word.encode()).hexdigest() for word in words]
    assert all(word not in result.stdout+result.stderr for word in words)
    original=output.read_bytes()
    offline_cli(tmp_path,'prepare',str(source),str(output),expected=1)
    assert output.read_bytes()==original
    dry=offline_cli(tmp_path,'upload',str(output),'--pre-hashed','--dry-run')
    assert json.loads(dry.stdout)=={'digests':4,'blank_lines':0,'dry_run':True}
    streamed=offline_cli(tmp_path,'upload','-','--dry-run',input_data='private stdin phrase\n')
    assert json.loads(streamed.stdout)['digests']==1 and 'private stdin phrase' not in streamed.stdout+streamed.stderr


def test_cli_badlist_invalid_input_has_no_output_or_secret_diagnostics(tmp_path):
    source=tmp_path/'input'; output=tmp_path/'output'
    for value,flags in [(b'good\nsecret-invalid-utf8-\xff\n',[]),
                        ((('secret-'+uuid4().hex)*5+'\n').encode(),[]),
                        (b'a'*64+b'\nsecret-not-a-digest\n',['--pre-hashed'])]:
        source.write_bytes(value)
        result=offline_cli(tmp_path,'prepare',str(source),str(output),*flags,expected=1)
        assert not output.exists() and 'secret-' not in result.stderr
        assert not list(tmp_path.glob('.dgp-badlist-*'))


def test_cli_badlist_upload_batches_pagination_and_mandatory_enforcement(api,db,token,base_url,tmp_path):
    marker=uuid4().hex
    words=[f'Imported blocklist {marker} record {index}!' for index in range(260)]
    hashes={hashlib.sha256(word.encode()).hexdigest() for word in words}
    source=tmp_path/'words'; source.write_text('\n'.join(words)+'\n')
    result=run_cli(base_url,tmp_path,'system','badlist','upload',str(source),token=token)
    assert result=={'digests':260,'blank_lines':0,'submitted':260,'batches':3}
    assert db.execute('SELECT count(*) FROM breached_password WHERE hash=ANY(%s)',(list(hashes),)).fetchone()[0]==260
    result=run_cli(base_url,tmp_path,'system','badlist','upload',str(source),token=token)
    assert result['submitted']==260 # repeated batches are harmless; this is not an inserted-row count
    observed=[]; after=None
    while True:
        args=['system','badlist','show','--limit','73']
        if after: args+=['--after',after.upper()]
        page=run_cli(base_url,tmp_path,*args,token=token)
        assert 0<len(page['items'])<=73
        observed+=page['items']; after=page['next_after']
        if not after: break
    assert observed==sorted(set(observed)) and hashes<=set(observed)
    for query in ('?limit=0','?limit=257','?after=bad','?unknown=true'):
        assert api.get('/api/v1/system/breached-passwords'+query).status==400
    # A primary-password enrollment still rejects an imported breach even if strong.
    person=api.post('/api/v1/persons',data={'name':'breach_'+uuid4().hex,'display_name':'Breach check'}).json()
    reset=api.post('/api/v1/persons/'+person['uuid']+'/credential-reset',data={}).json()['token']
    edit=api.post('/api/v1/credential-updates',data={'reset_token':reset}).json()['token']
    denied=api.post('/api/v1/credential-updates/current/mfa/start',data={'label':'test','password':words[0]},headers={'X-DGP-Credential-Update':edit})
    assert denied.status==400


def test_cli_badlist_complete_validation_precedes_upload(db,token,base_url,tmp_path):
    digest=hashlib.sha256(uuid4().bytes).hexdigest()
    source=tmp_path/'bad-digests';source.write_text((digest+'\n')*140+'malformed-secret-line\n')
    run_cli(base_url,tmp_path,'system','badlist','upload',str(source),'--pre-hashed',token=token,expected=1)
    assert db.execute('SELECT count(*) FROM breached_password WHERE hash=%s',(digest,)).fetchone()[0]==0


def test_cli_badlist_read_and_write_have_current_domain_authority(api,anonymous,person,base_url,tmp_path):
    account=enroll(api,anonymous,person);session=login(anonymous,account)
    endpoint='/api/v1/system/breached-passwords'
    assert anonymous.get(endpoint).status==403
    grant(api,person,'domain_admins')
    assert anonymous.get(endpoint+'?limit=1').status==200
    digest=hashlib.sha256(uuid4().bytes).hexdigest()
    assert anonymous.post(endpoint,data={'sha256':[digest]}).status==403
    login(anonymous,account,reauth=True)
    source=tmp_path/'hash';source.write_text(digest.upper()+'\n')
    result=run_cli(base_url,tmp_path,'system','badlist','upload',str(source),'--pre-hashed',token=session['token'])
    assert result['submitted']==1
