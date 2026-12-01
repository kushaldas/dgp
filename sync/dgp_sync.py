"""One-shot RFC 4533 importer; DGP is the only durable checkpoint authority."""
from pathlib import Path
import base64
import hashlib
import json
import os
import sys
import time
import tomllib
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

import ldap
import ldap.filter
from ldap.ldapobject import LDAPObject
from ldap.syncrepl import SyncreplConsumer
from dgp_client import Client, ApiError

USER = 'urn:ietf:params:scim:schemas:core:2.0:User'
GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group'
BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest'
ACCOUNT = 'urn:dgp:params:scim:schemas:extension:1.0:Account'
GROUP_EXTENSION = 'urn:dgp:params:scim:schemas:extension:1.0:Group'


def private_file(path):
    """Reject accidentally public worker credentials without disclosing their contents."""
    path = Path(path)
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError('Credential files must be private regular files (0400/0600)')
    if not path.is_file() or path.stat().st_size > 65536:
        raise ValueError('Invalid credential file')
    value=path.read_text().strip()
    if not value: raise ValueError('Credential file is empty')
    return value


class Consumer(LDAPObject, SyncreplConsumer):
    """Collect one bounded refresh transaction without committing its cookie locally."""
    def __init__(self, config, checkpoint):
        uri = urlsplit(config['uri'])
        if uri.scheme != 'ldaps' or not uri.hostname or uri.username or uri.password or uri.path not in ('','/') or uri.query or uri.fragment:
            raise ValueError('Source URI must be an LDAPS origin')
        super().__init__(config['uri'])
        self.set_option(ldap.OPT_REFERRALS, 0)
        self.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
        self.set_option(ldap.OPT_TIMEOUT, 30)
        self.set_option(ldap.OPT_X_TLS_CACERTFILE, config['ca'])
        self.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
        self.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
        self.simple_bind_s(config['bind_dn'], private_file(config['password_file']))
        self.uuid_attribute=config.get('uuid_attribute','entryUUID').lower()
        if self.uuid_attribute not in ('entryuuid','nsuniqueid'): raise ValueError('uuid_attribute must be entryUUID or nsUniqueId')
        # Additional source authority is explicit; never guess credential attributes.
        self.import_posix = config.get('import_posix', False)
        if not isinstance(self.import_posix, bool): raise ValueError('import_posix must be boolean')
        self.ssh_attribute = config.get('ssh_attribute', '').lower()
        if self.ssh_attribute not in ('', 'sshpublickey', 'ipasshpubkey'):
            raise ValueError('ssh_attribute must be sshPublicKey or ipaSshPubKey')
        self.password_attribute = config.get('unix_password_attribute', '').lower()
        if self.password_attribute not in ('', 'userpassword', 'sambantpassword', 'ipanthash'):
            raise ValueError('Unsupported machine-password source attribute')
        self.primary_password_attribute = config.get('primary_password_attribute', '').lower()
        if self.primary_password_attribute not in ('', 'userpassword', 'sambantpassword', 'ipanthash'):
            raise ValueError('Unsupported primary-password source attribute')
        self.config = config
        self.checkpoint = checkpoint
        self.namespace = UUID(checkpoint['source'])
        self.existing = {e['externalId']:e for e in checkpoint['entries'] if not e['deleted']}
        self.changed, self.present, self.deleted = {}, set(), set()
        self.sweep = False
        self.cookie = None
        self.fingerprint = hashlib.sha256(json.dumps({k:v for k,v in config.items() if k != 'password_file'},sort_keys=True).encode()).hexdigest()
        if checkpoint['state']:
            previous = json.loads(checkpoint['state'])
            if previous['configuration'] != self.fingerprint:
                raise ValueError('Source configuration changed; request force-refresh before continuing')
            self.cookie = base64.b64decode(previous['cookie'],validate=True)
        self.max_entry_bytes = config.get('max_entry_bytes', 1048576)
        if not 1024 <= self.max_entry_bytes <= 8388608:
            raise ValueError('max_entry_bytes must be between 1024 and 8388608')

    def syncrepl_get_cookie(self):
        return self.cookie

    def syncrepl_set_cookie(self, cookie):
        self.cookie = cookie.encode() if isinstance(cookie,str) else cookie

    def syncrepl_entry(self, dn, attrs, uuid):
        if sum(len(k)+sum(len(v) for v in values) for k,values in attrs.items()) > self.max_entry_bytes:
            raise ValueError('Source entry exceeds configured size bound')
        self.changed[uuid] = (dn, {k.lower():v for k,v in attrs.items()})
        self.present.add(uuid)
        self.deleted.discard(uuid)
        if len(self.changed)>1000: raise ValueError('More than 1000 changed entries; split the source search scope')

    def syncrepl_present(self, uuids, refreshDeletes=False):
        if uuids is not None: self.present.update(uuids)
        elif not refreshDeletes: self.sweep = True

    def syncrepl_delete(self, uuids):
        self.deleted.update(uuids)
        for uuid in uuids: self.changed.pop(uuid,None)

    def identity(self, source_uuid):
        return str(uuid5(self.namespace, source_uuid))

    def member_identity(self, dn):
        """Resolve immutable source UUIDs over the same verified connection, never by display name."""
        rows=self.search_s(dn,ldap.SCOPE_BASE,attrlist=['entryUUID','nsUniqueId'])
        if len(rows)!=1: raise ValueError('Group member is not a unique source entry')
        attrs={k.lower():v for k,v in rows[0][1].items()}
        values=attrs.get(self.uuid_attribute,[])
        if len(values)!=1: raise ValueError('Group member has no immutable source UUID')
        external=str(UUID(values[0].decode('ascii').replace('-','')))
        if external not in self.existing and external not in self.changed:
            raise ValueError('Group member is outside this source search scope')
        return self.identity(external)

    def confirm_absent(self):
        """Confirm inferred deletions against source UUIDs before deleting directory entries.

        Some native 389 refresh-only responses omit unchanged UUIDs while ending
        with refreshDeletes=false. A missing present callback alone must never
        delete a still-visible account. Explicit delete events remain authoritative.
        """
        candidates=set(self.existing)-self.present-set(self.changed)-self.deleted
        if not self.sweep or not candidates:return
        ordered=sorted(candidates)
        for offset in range(0,len(ordered),100):
            chunk=set(ordered[offset:offset+100])
            clauses=[]
            for external in chunk:
                value=UUID(external).hex
                value='-'.join(value[i:i+8] for i in range(0,32,8)) if self.uuid_attribute=='nsuniqueid' else str(UUID(external))
                clauses.append('('+self.uuid_attribute+'='+ldap.filter.escape_filter_chars(value)+')')
            source_filter=self.config.get('filter','(|(objectClass=inetOrgPerson)(objectClass=groupOfNames))')
            query='(&'+source_filter+'(|'+''.join(clauses)+'))'
            rows=self.search_s(self.config['base'],ldap.SCOPE_SUBTREE,filterstr=query,attrlist=[self.uuid_attribute])
            present=set()
            for dn,attrs in rows:
                values={k.lower():v for k,v in attrs.items()}.get(self.uuid_attribute,[])
                if len(values)!=1:raise ValueError('Cannot confirm immutable source identity')
                present.add(str(UUID(values[0].decode('ascii').replace('-',''))))
            if not present <= chunk:raise ValueError('Unexpected source identity during deletion confirmation')
            self.deleted.update(chunk-present)

    def operations(self):
        self.confirm_absent()
        operations=[]
        for external,(dn,attrs) in self.changed.items():
            classes={v.decode('ascii').lower() for v in attrs.get('objectclass',[])}
            def single(name,default=None):
                values=attrs.get(name,[])
                if len(values)>1: raise ValueError('Source single-valued attribute has multiple values')
                return values[0].decode('utf-8') if values else default
            person=bool(classes & {'person','inetorgperson','posixaccount'})
            group=bool(classes & {'groupofnames','groupofuniquenames','posixgroup'})
            if person==group: raise ValueError('Source filter must select only unambiguous people or groups')
            if person:
                data={'schemas':[USER],'externalId':external,'userName':single('uid'),
                      'displayName':single('displayname',single('cn')),'emails':[{'value':v.decode('utf-8'),'primary':i==0} for i,v in enumerate(attrs.get('mail',[]))]}
                # Native 389 sync entries omit operational attributes, including
                # nsAccountLock. Fetch it explicitly, binding the DN lookup back to
                # the immutable UUID so a rename/reassignment cannot cross accounts.
                rows=self.search_s(dn,ldap.SCOPE_BASE,attrlist=[self.uuid_attribute,'nsAccountLock'])
                if len(rows)!=1:raise ValueError('Cannot resolve source account validity')
                operational={k.lower():v for k,v in rows[0][1].items()}
                identities=operational.get(self.uuid_attribute,[])
                if len(identities)!=1 or str(UUID(identities[0].decode('ascii').replace('-','')))!=external:
                    raise ValueError('Source identity changed during account validity lookup')
                locked=operational.get('nsaccountlock',[])
                if len(locked)>1 or (locked and locked[0].lower() not in (b'true',b'false')):
                    raise ValueError('Invalid source account lock')
                data['active']=not locked or locked[0].lower()!=b'true'
                kind='Users'
            else:
                member_dns=attrs.get('member',attrs.get('uniquemember',[]))
                members=[self.member_identity(v.decode('utf-8')) for v in member_dns]
                # POSIX-only memberUid is a name, so resolve it explicitly to an immutable UUID.
                if attrs.get('memberuid'): raise ValueError('Use DN-valued member/uniqueMember groups; memberUid alone is ambiguous')
                data={'schemas':[GROUP],'externalId':external,'displayName':single('cn'),
                      'members':[{'value':value} for value in members]}
                kind='Groups'
            extra = {}
            if self.import_posix:
                number = single('uidnumber' if person else 'gidnumber')
                if number is not None:
                    if not number.isascii() or not number.isdecimal(): raise ValueError('Invalid source POSIX number')
                    # DGP uses one number as account UID and private GID. Do not silently
                    # change a source's distinct primary-group semantics.
                    if person and single('gidnumber') != number:
                        raise ValueError('Source UID/GID differ; explicitly remap before importing')
                    extra['posix'] = {'gidnumber':int(number), 'shell':single('loginshell','/bin/sh') if person else '/bin/sh'}
                # Missing POSIX attributes preserve existing allocations, which are
                # retained across deletion to prevent numeric identity reuse.
            if person and self.ssh_attribute:
                values = attrs.get(self.ssh_attribute, [])
                if len(values)>64: raise ValueError('Too many source SSH keys')
                extra['ssh_public_keys'] = {'ldap-'+hashlib.sha256(v).hexdigest()[:32]:v.decode('utf-8') for v in values}
            for target, attribute in (('unix_password', self.password_attribute), ('primary_password', self.primary_password_attribute)):
                if not person or not attribute: continue
                values = attrs.get(attribute, [])
                if len(values)>1: raise ValueError('Source password attribute must have one value')
                if not values:
                    extra[target] = None
                else:
                    value = values[0]
                    if len(value)>4096: raise ValueError('Source password exceeds import bound')
                    if attribute == 'ipanthash':
                        if len(value)!=16: raise ValueError('Invalid binary IPA password hash')
                        encoded = 'ipaNTHash: '+base64.b64encode(value).decode('ascii')
                    else:
                        encoded = value.decode('utf-8')
                        if attribute == 'sambantpassword': encoded = 'sambaNTPassword: '+encoded
                    extra[target] = encoded
            if extra:
                extension = ACCOUNT if person else GROUP_EXTENSION
                data['schemas'].append(extension)
                data[extension] = extra
            operations.append({'method':'PUT','path':'/'+kind+'/'+self.identity(external),'data':data})
        for external in sorted(self.deleted):
            entry=self.existing.get(external)
            if entry: operations.append({'method':'DELETE','path':('/Users/' if entry['kind']=='person' else '/Groups/')+entry['id']})
        if len(operations)>1000: raise ValueError('More than 1000 operations; split the source search scope')
        return operations


def synchronize(config):
    """Retrieve state, finish source refresh, and commit entries and new state together."""
    target=config['dgp']
    client=Client(target['uri'],target.get('ca'),private_file(target['token_file']))
    checkpoint=client.request('GET','/scim/v2/SyncState')
    consumer=Consumer(config['source'],checkpoint)
    try:
        attributes=['objectClass','uid','cn','displayName','mail','member','uniqueMember','memberUid','nsAccountLock','entryUUID','nsUniqueId']
        if consumer.import_posix: attributes.extend(['uidNumber','gidNumber','loginShell'])
        attributes.extend(a for a in (consumer.ssh_attribute, consumer.password_attribute, consumer.primary_password_attribute) if a)
        msgid=consumer.syncrepl_search(config['source']['base'],ldap.SCOPE_SUBTREE,mode='refreshOnly',
            filterstr=config['source'].get('filter','(|(objectClass=inetOrgPerson)(objectClass=groupOfNames))'),
            attrlist=attributes)
        consumer.syncrepl_poll(msgid,timeout=60,all=1)
        if consumer.cookie is None: raise ValueError('Source did not provide a completed synchronization cookie')
        operations=consumer.operations()
        cookie=json.dumps({'configuration':consumer.fingerprint,'cookie':base64.b64encode(consumer.cookie).decode()},sort_keys=True)
        result=client.request('POST','/scim/v2/Bulk',{'schemas':[BULK],'batch_id':str(uuid4()),'from_state':checkpoint['revision'],'to_state':cookie,'Operations':operations})
        return {'operations':len(operations),'revision':result['revision']}
    finally: consumer.unbind_s()


def main():
    """Run once by default, or repeatedly at an explicit operator-selected interval."""
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config');parser.add_argument('--interval',type=int,default=0)
    args=parser.parse_args()
    if args.interval and args.interval<10: parser.error('interval must be at least 10 seconds')
    while True:
        try:
            config=tomllib.loads(Path(args.config).read_text())
            print(json.dumps(synchronize(config)),flush=True)
        except (ApiError,ValueError,OSError,ldap.LDAPError,KeyError):
            # LDAP exceptions can include DNs and server diagnostics; keep logs metadata-only.
            print('Synchronization failed; checkpoint was not advanced.',file=sys.stderr,flush=True)
            if not args.interval: return 1
        if not args.interval:return 0
        time.sleep(args.interval)


if __name__=='__main__': sys.exit(main())
