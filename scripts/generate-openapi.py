import json
from pathlib import Path
uuid = {'type': 'string', 'format': 'uuid'}
text = {'type': 'string'}
nullable_date = {'type': ['string', 'null'], 'format': 'date-time'}
def obj(properties, required=()):
 return {'type':'object','additionalProperties':False,'properties':properties,'required':list(required)}
schemas = {}
schemas['PersonInput'] = obj({'name':{'type':'string','maxLength':64},'display_name':{'type':'string','maxLength':256},'legal_name':{'type':['string','null'],'maxLength':256},'mail':{'type':'array','maxItems':16,'items':{'type':'string','format':'email'}},'valid_from':nullable_date,'expires_at':nullable_date},['name','display_name'])
schemas['GroupInput'] = obj({'name':text,'description':text,'mail':{'type':'array','items':text},'entry_managed_by':{'type':['string','null'],'format':'uuid'}},['name'])
schemas['GroupDetails'] = obj({k:v for k,v in schemas['GroupInput']['properties'].items() if k!='entry_managed_by'},['name'])
schemas['ServiceInput'] = obj({**{k:v for k,v in schemas['PersonInput']['properties'].items() if k!='legal_name'},'entry_managed_by':uuid},['name','display_name','entry_managed_by'])
schemas['ServiceDetails'] = obj({k:v for k,v in schemas['ServiceInput']['properties'].items() if k!='entry_managed_by'},['name','display_name'])
schemas['Policy'] = obj({'auth_expiry':{'type':'integer','minimum':1,'maximum':31536000},'privilege_expiry':{'type':'integer','minimum':1,'maximum':3600},'password_minimum_length':{'type':'integer','minimum':1,'maximum':128},'credential_type_minimum':{'type':'string','enum':['any','mfa','passkey','attested_passkey']},'webauthn_attestation_ca_list':{'type':'array','items':text,'uniqueItems':True},'limit_search_max_results':{'type':'integer','minimum':1,'maximum':100000},'limit_search_max_filter_test':{'type':'integer','minimum':1,'maximum':1000000},'allow_primary_cred_fallback':{'type':'boolean'}})
schemas['Error'] = obj({'error':text},['error'])
schemas['PersonInput']['properties']['name']['description'] = 'Reserved names cannot be created. Existing built-in admin/idm_admin identities must retain their names.'
paths={}
def route(path, method, summary, body=None, public=False, edit=False, revision=False, page=False, status='200'):
 path='/api/v1'+path
 op={'summary':summary,'operationId':method+'_'+path.replace('/','_').replace('{','').replace('}','').replace('-','_'),'responses':{status:{'description':'Success'},'400':{'description':'Invalid request'},'401':{'description':'Authentication required'},'403':{'description':'Capability or write privilege required'},'409':{'description':'Conflicting name or stale revision'},'503':{'description':'Directory unavailable'}}}
 op['tags']=[path.split('/')[3]]
 if public: op['security']=[]
 if edit: op['security']=[{'credentialUpdate':[]}]
 params=[]
 for part in path.split('/'):
  if part.startswith('{'): params.append({'name':part[1:-1],'in':'path','required':True,'schema':text if part in ('{entry}','{label}','{name}','{key}') else uuid})
 if revision: params.append({'name':'revision','in':'query','required':True,'schema':{'type':'integer','minimum':1}})
 if page: params.extend([{'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':100,'default':50}},{'name':'after','in':'query','schema':uuid}])
 if params: op['parameters']=params
 if body is not None: op['requestBody']={'required':True,'content':{'application/json':{'schema':{'$ref':'#/components/schemas/'+body} if isinstance(body,str) else body}}}
 paths.setdefault(path,{})[method]=op
route('/public/session','get','Check live anonymous reader without creating a session; send no Authorization header',public=True)
for collection,body in [('persons','PersonInput'),('groups','GroupInput'),('service-accounts','ServiceInput')]:
 route('/'+collection,'get','List live '+collection,page=True)
 route('/'+collection,'post','Create '+collection,body,status='201')
 route('/'+collection+'/{id}','get','Get live entry')
 route('/'+collection+'/{id}','put','Replace editable attributes',{'persons':'PersonInput','groups':'GroupDetails','service-accounts':'ServiceDetails'}[collection],revision=True)
 partial_schema = {'persons':'PersonInput','groups':'GroupDetails','service-accounts':'ServiceDetails'}[collection]
 partial = obj(schemas[partial_schema]['properties']); partial['minProperties'] = 1
 route('/'+collection+'/{id}','patch','Change supplied metadata; preserve omitted fields',partial,revision=True)
 route('/'+collection+'/{id}','delete','Delete entry',revision=True,status='204' if collection=='service-accounts' else '200')
for base in ['/recycle-bin','/groups/{id}/members']:
 route(base,'get','List directory records',page=True)
route('/recycle-bin/{id}','get','Inspect recycled person')
route('/recycle-bin/{id}/revive','post','Revive person',revision=True)
route('/groups/{id}/members','put','Replace direct membership',obj({'members':{'type':'array','maxItems':512,'uniqueItems':True,'items':uuid}},['members']),revision=True)
for collection in ['groups','service-accounts']:
 route('/'+collection+'/{id}/manager','put','Change entry manager',obj({'entry_managed_by':{'type':['string','null'] if collection=='groups' else 'string','format':'uuid'}},['entry_managed_by']),revision=True)
route('/groups/{id}/policy','put','Set complete explicit policy','Policy',revision=True)
route('/groups/{id}/policy','delete','Remove explicit policy',revision=True)
for field in ['memberof','policy']:
 route('/entries/{id}/'+field,'get','Read effective '+field)
schemas['FederationContinuation']=obj({'route':{'type':'string','enum':['portal','admin','device','oauth'],'default':'portal'},'oauth_flow':{'type':'string','maxLength':8192,'description':'Existing opaque browser-bound OAuth login flow; required for route oauth.'}})
route('/auth/start','post','Begin login or same-credential step-up; federated step returns challenge.authorization_url',obj({'name':text,'credential':{'type':['string','null'],'format':'uuid'},'reauth':{'type':'boolean','default':False},'continuation':{'$ref':'#/components/schemas/FederationContinuation'}},['name']),public=True)
paths['/api/v1/auth/start']['post']['responses']['429']={'description':'External login limit reached; wait Retry-After seconds'}
schemas['FederationConfig']=obj({'display_name':{'type':'string','minLength':1,'maxLength':256},'issuer':{'type':'string','format':'uri','maxLength':2048},'client_id':{'type':'string','minLength':1,'maxLength':256},'public':{'type':'boolean','default':False},'enabled':{'type':'boolean','default':True},'legacy_crypto':{'type':'boolean','default':False,'description':'Require RS256 instead of ES256.'},'ca_pem':{'type':['string','null'],'maxLength':8192,'description':'Optional additional PEM CA trust; never a filesystem path.'}},['display_name','issuer','client_id'])
federation_config={'$ref':'#/components/schemas/FederationConfig'}
federation_secret={'type':'string','writeOnly':True,'minLength':1,'maxLength':4096}
route('/system/federation','get','List inbound providers; idm_oauth2_client_admins required')
route('/system/federation','post','Discover and register inbound trust; elevated idm_oauth2_client_admins required',obj({'name':{'type':'string','pattern':'^[a-z0-9_.-]{1,64}$'},'config':federation_config,'secret':federation_secret},['name','config']),status='201')
route('/system/federation/{name}','get','Inspect public provider settings and revision; never returns secret')
route('/system/federation/{name}','put','Replace trust and revoke bound sessions; issuer, client_id and type are immutable',obj({'revision':{'type':'integer','minimum':1},'config':federation_config,'secret':federation_secret,'rediscover':{'type':'boolean','default':False}},['revision','config']))
route('/system/federation/{name}','delete','Withdraw provider trust and revoke bound sessions',revision=True,status='204')
route('/federation/providers','get','Minimal enabled-provider directory for idm_oauth2_account_admins')
route('/persons/{id}/credentials/federated','post','Enroll explicit subject; elevated idm_oauth2_account_admins and source ownership required',obj({'provider':uuid,'subject':{'type':'string','minLength':1,'maxLength':255,'writeOnly':True,'description':'Exact printable ASCII OIDC subject, never email matching.'},'label':{'type':'string','minLength':1,'maxLength':128}},['provider','subject','label']),status='201')
route('/federation/callback','get','Consume browser-bound external proof and redirect to fixed local continuation',public=True,status='303')
paths['/federation/callback']=paths.pop('/api/v1/federation/callback')
paths['/federation/callback']['get']['responses']['401']={'description':'Generic HTML sign-in failure; start a new ceremony'}
for path,prop in [('totp','code'),('password','password')]:
 route('/auth/'+path,'post','Continue server-held authentication challenge',obj({prop:{'type':'string','writeOnly':True}},[prop]),public=True)
route('/auth/passkey','post','Complete WebAuthn assertion',{'type':'object','description':'WebAuthn PublicKeyCredential response; challenge state stays on the server.'},public=True)
route('/auth/session','get','Inspect current session and capabilities')
route('/auth/logout','post','Revoke current session',status='204')
route('/persons/{id}/sessions','get','List session metadata')
route('/persons/{id}/sessions/{session}','delete','Revoke an account session',status='204')
route('/system/revoke-sessions','post','Revoke domain sessions',status='204')
route('/bootstrap/complete','post','Permanently retire bootstrap authentication',status='204')
route('/persons/{id}/credential-reset','post','Issue a single-use enrollment invitation',obj({'ttl':{'type':'integer','minimum':1,'maximum':86400,'default':3600}}),status='201')
route('/persons/{id}/credential-updates','post','Begin authenticated credential editing',status='201')
route('/persons/{id}/credentials/import-password','post','Import a migration-only single-factor primary password; elevated people administrators only',obj({'hash':{'type':'string','minLength':1,'maxLength':4096,'writeOnly':True}},['hash']))
route('/persons/{id}/credentials','get','Inspect enrolled credential metadata')
route('/persons/{id}/softlock-reset','post','Clear credential soft locks',status='204')
route('/credential-updates','post','Exchange enrollment invitation',obj({'reset_token':{'type':'string','writeOnly':True}},['reset_token']),public=True,status='201')
route('/credential-updates/current','get','Inspect staged changes',edit=True)
route('/credential-updates/current','delete','Cancel staged changes',edit=True,status='204')
route('/credential-updates/current/mfa/start','post','Begin password and TOTP enrollment',obj({'label':text,'password':{'type':'string','writeOnly':True,'maxLength':128}},['label','password']),edit=True)
route('/credential-updates/current/mfa/finish','post','Prove newly enrolled TOTP device',obj({'code':text},['code']),edit=True)
route('/credential-updates/current/passkey/start','post','Begin ordinary or attested passkey registration',obj({'label':text,'attested':{'type':'boolean','default':False}},['label']),edit=True)
route('/credential-updates/current/passkey/finish','post','Verify passkey registration',{'type':'object','description':'WebAuthn registration PublicKeyCredential response.'},edit=True)
route('/credential-updates/current/remove','post','Stage a credential removal',obj({'credential':uuid},['credential']),edit=True)
route('/credential-updates/current/label','put','Stage credential label change',obj({'credential':uuid,'label':text},['credential','label']),edit=True)
route('/credential-updates/current/password','put','Stage primary password change; retain authenticator',obj({'credential':uuid,'password':{'type':'string','writeOnly':True,'maxLength':128}},['credential','password']),edit=True)
route('/credential-updates/current/recovery-codes','post','Stage replacement single-use recovery codes',obj({'credential':uuid},['credential']),edit=True)
route('/credential-updates/current/recovery-codes','delete','Stage revocation of all recovery codes',obj({'credential':uuid},['credential']),edit=True)
route('/credential-updates/current/commit','post','Commit all staged changes atomically',edit=True)
route('/service-accounts/{id}/tokens','get','List owned service token metadata')
route('/service-accounts/{id}/tokens','post','Issue an owned service token',obj({'label':text,'expires_at':nullable_date,'readwrite':{'type':'boolean','default':False},'compact':{'type':'boolean','default':False}},['label']),status='201')
route('/service-accounts/{id}/tokens/{token}','delete','Revoke one owned service token',status='204')
route('/schema','get','Inspect supported entry attribute schemas')
custom_name={'type':'string','pattern':'^x_[a-z][a-z0-9_]{0,61}$','maxLength':64}
custom_names={'type':'array','maxItems':64,'uniqueItems':True,'items':custom_name}
schemas['CustomAttribute']=obj({'description':{'type':'string','maxLength':1024},'syntax':{'type':'string','enum':['string','integer','boolean','uuid']},'multivalue':{'type':'boolean','default':False},'max_length':{'type':'integer','minimum':1,'maximum':4096,'default':1024},'max_items':{'type':'integer','minimum':1,'maximum':64,'default':32}},['description','syntax'])
schemas['CustomClass']=obj({'description':{'type':'string','maxLength':1024},'base':{'type':'string','enum':['person','group','service']},'attributes':{**custom_names,'minItems':1},'required':custom_names},['description','base','attributes'])
schemas['CustomAccessTarget']=obj({'kind':{'type':'string','enum':['person','group','service']},'entries':{'type':'array','maxItems':128,'uniqueItems':True,'items':uuid},'memberof':{'type':['string','null'],'format':'uuid'}},['kind'])
schemas['CustomAccessProfile']=obj({'description':{'type':'string','maxLength':1024},'receiver':uuid,'target':{'$ref':'#/components/schemas/CustomAccessTarget'},'read':custom_names,'write':custom_names,'assign_classes':{'type':'boolean','default':False}},['description','receiver','target'])
for base,kind,schema_type,role in [('/schema/attributes','attribute','CustomAttribute','idm_schema_admins'),('/schema/classes','class','CustomClass','idm_schema_admins'),('/system/access-controls','profile','CustomAccessProfile','idm_access_control_admins')]:
 config={'$ref':'#/components/schemas/'+schema_type}
 route(base,'get','Inspect active custom '+kind+' definitions'+('; access-control administrator required' if kind=='profile' else ''))
 route(base,'post','Create custom '+kind+'; elevated '+role+' required',obj({'name':custom_name,'config':config},['name','config']),status='201')
 route(base+'/{name}','get','Inspect custom '+kind+' and its revision')
 route(base+'/{name}','put','Replace custom '+kind+' after validating dependencies and stored values',obj({'revision':{'type':'integer','minimum':1},'config':config},['revision','config']))
 route(base+'/{name}','delete','Delete unused custom '+kind+'; names remain reserved',revision=True,status='204')
schemas['ExtensionPatch']=obj({'revision':{'type':'integer','minimum':0},'classes':{'type':'array','maxItems':16,'uniqueItems':True,'items':custom_name},'attributes':{'type':'object','maxProperties':64,'additionalProperties':True,'description':'Typed custom fields; null removes, omitted values are preserved. No built-in attributes.'}},['revision'])
route('/entries/{id}/extensions','get','Project only currently readable auxiliary attributes and their shared extension revision')
route('/entries/{id}/extensions','patch','Atomically patch classes and attributes under live grants, source ownership and separate revision','ExtensionPatch')

route('/system/domain','get','Inspect domain configuration')
route('/system/domain','put','Replace domain settings',obj({'display_name':text,'allow_easter_eggs':{'type':'boolean'},'hmac_name_feature':{'type':'boolean'},'revision':{'type':'integer'}},['display_name','revision']))
route('/system/denied-names','get','List denied and intrinsic reserved names')
route('/system/denied-names','put','Replace configurable denied names',obj({'names':{'type':'array','items':text}},['names']),status='204')
route('/system/denied-names','patch','Atomically append and remove configurable denied names',obj({'append':{'type':'array','maxItems':4096,'items':text},'remove':{'type':'array','maxItems':4096,'items':text}}),status='204')
route('/system/anonymous','get','Inspect anonymous visibility window')
route('/system/anonymous','put','Set anonymous visibility window',obj({'valid_from':nullable_date,'expires_at':nullable_date}),status='204')
route('/system/breached-passwords','get','Inspect a page of exposed-password digests')
paths['/api/v1/system/breached-passwords']['get']['parameters']=[{'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':256,'default':100}},{'name':'after','in':'query','schema':{'type':'string','pattern':'^[0-9a-fA-F]{64}$'}}]
route('/system/breached-passwords','post','Import exposed-password digests',obj({'sha256':{'type':'array','maxItems':128,'items':{'type':'string','pattern':'^[0-9a-fA-F]{64}$'}}},['sha256']),status='204')
route('/system/domain/image','put','Upload validated domain image',status='204')
paths['/api/v1/system/domain/image']['put']['requestBody']={'required':True,'content':{'application/octet-stream':{'schema':{'type':'string','format':'binary'}}}}
route('/system/domain/image','delete','Remove domain image',status='204')
for collection in ['persons','groups']:
 route('/public/'+collection,'get','Read anonymous public directory projection',public=True,page=True)
 route('/public/'+collection+'/{entry}','get','Read public entry by UUID or name',public=True)
 paths['/api/v1/public/'+collection+'/{entry}']['get']['parameters'][0]['schema']={'type':'string'}
route('/entries/{id}/posix','get','Read POSIX identity',public=True)
route('/entries/{id}/posix','put','Enable or update POSIX identity',obj({'gidnumber':{'type':['integer','null'],'minimum':1,'maximum':2147483647},'shell':{'type':['string','null']},'revision':{'type':'integer','minimum':0}},['revision']))
route('/entries/{id}/ssh','get','List labeled public keys')
route('/entries/{id}/ssh/{label}','put','Store validated OpenSSH public key',obj({'public_key':text},['public_key']))
route('/entries/{id}/ssh/{label}','delete','Revoke one labeled SSH key',status='204')
route('/entries/{id}/unix-password','put','Set isolated machine password',obj({'password':{'type':'string','writeOnly':True,'minLength':15,'maxLength':128}},['password']),status='204')
route('/entries/{id}/unix-password','delete','Remove machine password',status='204')
route('/entries/{id}/unix-password/import','post','Import a bounded legacy machine hash; elevated Unix administrator required',obj({'hash':{'type':'string','writeOnly':True,'minLength':1,'maxLength':4096}},['hash']),status='204')
for collection in ['accounts','groups']:
 route('/unix/'+collection,'get','Enumerate host identities',page=True,public=True)
 route('/unix/'+collection+'/{entry}','get','Resolve host identity by name, UUID or number',public=True)
route('/unix/ssh/{entry}','get','Resolve SSH keys for a valid account',public=True)
route('/unix/authenticate','post','Prove a machine password without creating a web session',obj({'name':text,'password':{'type':'string','writeOnly':True}},['name','password']),public=True)
route('/credential-updates/current/ssh','put','Stage labeled SSH key addition or removal',obj({'label':text,'public_key':{'type':['string','null']}},['label']),edit=True)
route('/credential-updates/current/unix-password','put','Stage machine password change or removal',obj({'password':{'type':['string','null'],'writeOnly':True}},[]),edit=True)
route('/system/mail','get','Inspect optional outgoing mail and public account workflows')
route('/system/mail','put','Configure outgoing mail and optional public forms',obj({'enabled':{'type':'boolean'},'allow_account_recovery':{'type':'boolean'},'allow_signup':{'type':'boolean'},'revision':{'type':'integer'}},['enabled','allow_account_recovery','allow_signup','revision']))
route('/system/message-queue','get','Inspect outgoing message metadata',page=True)
route('/system/message-queue/{id}','get','Inspect one message without bearer contents')
route('/system/message-queue/test','post','Queue a delivery test to an account address',obj({'person':uuid,'mail':{'type':['string','null']}},['person']),status='202')
for action in ['sent','resend']:
 route('/system/message-queue/{id}/'+action,'post','Change queued message delivery state',status='204')
route('/message-queue/claim','post','Lease one message to a dedicated sender token')
paths['/api/v1/message-queue/claim']['post']['responses']['204']={'description':'No due message'}
for action in ['ack','retry']:
 route('/message-queue/{id}/'+action,'post','Complete or retry a current message lease',obj({'lease':{'type':'string','writeOnly':True}},['lease']),status='204')
route('/persons/{id}/credential-reset-email','post','Queue an enrollment link to an existing account address',obj({'mail':{'type':['string','null']},'ttl':{'type':'integer','minimum':1,'maximum':86400,'default':3600}}),status='202')
route('/auth/features','get','Discover enabled public account forms',public=True)
route('/auth/recovery','post','Request an enumeration-resistant recovery email',obj({'mail':text},['mail']),public=True,status='202')
route('/auth/signup','post','Request mailbox verification for an optional public account',obj({'name':text,'display_name':text,'mail':text},['name','display_name','mail']),public=True,status='202')
route('/auth/signup/verify','post','Verify a mailbox and obtain an enrollment capability',obj({'token':{'type':'string','writeOnly':True}},['token']),public=True,status='201')
scopemap={'type':'object','additionalProperties':{'type':'array','items':text,'uniqueItems':True}}
federation_anchor=obj({'entity_id':{'type':'string','format':'uri','maxLength':2048},'keys':{'type':'array','minItems':1,'maxItems':16,'items':{'type':'object'}}},['entity_id','keys'])
oauth_federation=obj({'automatic_registration':{'type':'boolean','default':False,'description':'Explicit/manual RP registration remains the default. Enable to resolve unknown RP entity IDs through pinned trust anchors.'},'authority_hints':{'type':'array','maxItems':16,'items':{'type':'string','format':'uri'}},'trust_anchors':{'type':'array','maxItems':16,'items':federation_anchor},'entity_configuration_lifetime':{'type':'integer','minimum':60,'maximum':604800,'default':86400},'rp_cache_ttl':{'type':'integer','minimum':60,'maximum':86400,'default':3600},'request_object_max_age':{'type':'integer','minimum':30,'maximum':3600,'default':300},'organization_name':{'type':['string','null'],'maxLength':256},'organization_uri':{'type':['string','null'],'format':'uri'},'trust_marks':{'type':'array','maxItems':32,'items':{}},'ca_pem':{'type':['string','null'],'maxLength':65536}},[])
schemas['OAuthConfig']=obj({'display_name':text,'landing_url':{'type':['string','null'],'format':'uri'},'public':{'type':'boolean','default':False},'redirect_uris':{'type':'array','maxItems':32,'items':{'type':'string','format':'uri'}},'scope_map':scopemap,'supplemental_scope_map':scopemap,'claim_map':{'type':'object','additionalProperties':obj({'join':{'type':'string','enum':['array','csv','ssv']},'groups':scopemap},['groups'])},'consent_required':{'type':'boolean','default':True},'pkce_required':{'type':'boolean','default':True},'localhost_redirects':{'type':'boolean','default':False},'short_username':{'type':'boolean','default':False},'device_flow':{'type':'boolean','default':False},'legacy_crypto':{'type':'boolean','default':False},'refresh_expiry':{'type':'integer','minimum':300,'maximum':2592000,'default':43200},'federation':{'oneOf':[oauth_federation,{'type':'null'}]}},['display_name'])
configref={'$ref':'#/components/schemas/OAuthConfig'}
route('/system/oauth2','get','List application registrations')
route('/system/oauth2','post','Create an isolated OIDC application',obj({'name':text,'config':configref},['name','config']),status='201')
route('/system/oauth2/{name}','get','Inspect application configuration and key metadata')
route('/system/oauth2/{name}','put','Replace application configuration',obj({'revision':{'type':'integer'},'config':configref},['revision','config']))
route('/system/oauth2/{name}','delete','Delete an application and invalidate its grants',revision=True,status='204')
route('/system/oauth2/{name}/service-binding','get','Inspect the service identity bound to a confidential client')
route('/system/oauth2/{name}/service-binding','post','Bind a live service credential with OAuth administrative authority',obj({'service_token':{'type':'string','writeOnly':True}},['service_token']),status='204')
route('/system/oauth2/{name}/service-binding','delete','Remove a service binding and retire its grants',status='204')
route('/service-accounts/{id}/generated-password','post','Generate and rotate a read-only HTTP integration password',obj({'expires_at':nullable_date}),status='201')
route('/service-accounts/{id}/generated-password','delete','Revoke only the generated HTTP password',status='204')
route('/system/oauth2/{name}/secret','get','Retrieve confidential client secret with write privilege')
route('/system/oauth2/{name}/secret','post','Rotate confidential client secret')
route('/system/oauth2/{name}/keys','post','Schedule per-application key rotation',obj({'activate_at':nullable_date}))
route('/system/oauth2/{name}/keys/{key}','delete','Revoke one signing or encryption key',status='204')
route('/system/oauth2/{name}/image','put','Replace a validated application icon',status='204')
paths['/api/v1/system/oauth2/{name}/image']['put']['requestBody']={'required':True,'content':{'application/octet-stream':{'schema':{'type':'string','format':'binary'}}}}
route('/system/oauth2/{name}/image','delete','Remove application icon',status='204')
route('/applications','get','List currently authorized application launch links')
for endpoint,method,summary in [('/device_authorization','post','Start an explicitly enabled device authorization'),('/device/preview','post','Review a user code with a live human session'),('/device/decision','post','Approve or deny the exact session-bound device preview'),('/authorise','get','Validate authorization and start login or consent'),('/resume','post','Resume after a fresh browser-bound login'),('/consent','post','Approve or decline session-bound application consent'),('/token','post','Exchange a code, refresh, device or service grant'),('/token/introspect','post','Inspect a token with confidential client authentication'),('/token/revoke','post','Revoke an owning-client token family'),('/openid/{name}/token','post','Exchange a code or refresh token at a federation OP endpoint'),('/openid/{name}/.well-known/openid-federation','get','Fetch a signed OpenID Federation entity configuration'),('/openid/{name}/.well-known/openid-configuration','get','Discover per-client OpenID provider'),('/openid/{name}/.well-known/oauth-authorization-server','get','Discover per-client OAuth metadata'),('/openid/{name}/.well-known/webfinger','get','Discover the explicitly selected issuer'),('/openid/{name}/public_key.jwk','get','Fetch unrevoked public signing keys'),('/openid/{name}/userinfo','get','Read live, scope-filtered user claims'),('/openid/{name}/userinfo','post','Read live, scope-filtered user claims')]:
 path='/oauth2'+endpoint
 operation={'summary':summary,'security':[],'responses':{'200':{'description':'Protocol response'},'400':{'description':'OAuth protocol error'},'401':{'description':'Client or session authentication required'},'503':{'description':'Provider unavailable'}}}
 if '{name}' in path: operation['parameters']=[{'name':'name','in':'path','required':True,'schema':text}]
 if endpoint in ['/resume','/consent','/device/decision']:
  operation['security']=[{'sessionCookie':[]}];operation['requestBody']={'required':True,'content':{'application/json':{'schema':obj({'flow':text,'approve':{'type':'boolean'}},['flow'])}}}
 if endpoint.startswith('/token') or endpoint=='/device_authorization':
  operation['requestBody']={'required':True,'content':{'application/x-www-form-urlencoded':{'schema':{'type':'object','additionalProperties':text}}}}
 if endpoint=='/device/preview':
  operation['security']=[{'sessionCookie':[]}];operation['requestBody']={'required':True,'content':{'application/json':{'schema':obj({'user_code':{'type':'string','maxLength':32}},['user_code'])}}}
 if endpoint.endswith('/userinfo'): operation['security']=[{'oauthAccessToken':[]}]
 paths.setdefault(path,{})[method]=operation
route('/system/ldap','get','Inspect LDAPS settings')
route('/system/ldap','put','Replace LDAPS settings; base DN changes require restart',obj({'basedn':{'type':['string','null']},'allow_password_bind':{'type':'boolean'},'queryable_attrs':{'type':'integer','minimum':1,'maximum':256},'revision':{'type':'integer'}},['allow_password_bind','queryable_attrs','revision']))
route('/system/application','get','List password applications')
route('/system/application','post','Register a group-gated password application',obj({'name':text,'display_name':text,'allow_group':uuid},['name','display_name','allow_group']),status='201')
route('/system/application/{name}','put','Update application; changing group revokes passwords',obj({'display_name':text,'allow_group':uuid,'revision':{'type':'integer'}},['display_name','allow_group','revision']))
route('/system/application/{name}','delete','Remove application and revoke device passwords',revision=True,status='204')
route('/self/application-passwords','get','List eligible applications and own credential metadata')
route('/self/application-passwords','post','Generate one application/device password, returned once',obj({'application':text,'label':text},['application','label']),status='201')
route('/self/application-passwords/{id}','delete','Revoke one own device password',status='204')
radius_config = obj({'allowed_groups':{'type':'array','maxItems':64,'items':uuid},'vlan_rules':{'type':'array','maxItems':64,'items':obj({'group':uuid,'vlan':{'type':'integer','minimum':1,'maximum':4094}},['group','vlan'])},'reply_attributes':{'type':'object','additionalProperties':text}},['allowed_groups','vlan_rules','reply_attributes'])
route('/system/radius','get','Inspect network access and VLAN policy')
route('/system/radius','put','Replace network policy',obj({'config':radius_config,'revision':{'type':'integer'}},['config','revision']))
route('/persons/{id}/radius','get','Read own network secret')
route('/persons/{id}/radius','post','Generate isolated network secret; admin resets do not disclose it',status='201')
paths['/api/v1/persons/{id}/radius']['post']['responses']['204']={'description':'Another person reset without secret disclosure'}
route('/persons/{id}/radius','delete','Remove a network secret',status='204')
route('/radius/accounts/{entry}','get','Dedicated read-only RADIUS service obtains authorized control/reply attributes')
route('/entries/{id}/certificates','get','Inspect public-key certificate mappings')
route('/entries/{id}/certificates','post','Enroll a client certificate public key',obj({'certificate_pem':text,'label':text},['certificate_pem','label']),status='201')
route('/entries/{id}/certificates/{certificate}','delete','Revoke one account certificate mapping',status='204')
route('/radius/certificates/{fingerprint}','get','Dedicated RADIUS verifier checks key and immutable EAP identity')
paths['/api/v1/radius/certificates/{fingerprint}']['get']['parameters']=[{'name':'fingerprint','in':'path','required':True,'schema':text},{'name':'identity','in':'query','required':True,'schema':uuid}]
route('/radius/identities/{id}','get','Dedicated RADIUS service obtains current certificate-account VLAN policy')
route('/system/sync','get','List synchronization sources (system administrators)')
route('/system/sync','post','Create an incoming source',obj({'name':text},['name']),status='201')
route('/system/sync/{id}','get','Inspect synchronization authority and lifecycle')
route('/system/sync/{id}','put','Replace yielded attributes and credential portal',obj({'revision':{'type':'integer'},'yield_attributes':{'type':'array','items':text,'uniqueItems':True},'credential_portal':{'type':['string','null'],'format':'uri'}},['revision','yield_attributes']))
route('/system/sync/{id}/tokens','post','Issue a dedicated source token, returned once',obj({'label':text},['label']),status='201')
route('/system/sync/{id}/tokens','delete','Revoke every token without discarding source state',status='204')
route('/system/sync/{id}/force-refresh','post','Clear the source cookie and advance revision')
for action in ['finalise','terminate']:
 route('/system/sync/{id}/'+action,'post','Permanently '+action+' synchronization',obj({'confirm':text,'revision':{'type':'integer'}},['confirm','revision']))
route('/persons/{id}/sync','get','Own source portal and yielded attributes')
route('/scim/v2/SyncState','get','Dedicated sync token reads its own checkpoint and identities')
schemas['ScimPosix'] = obj({'gidnumber':{'type':'integer','minimum':1,'maximum':2147483647},'shell':{'type':'string','maxLength':256,'default':'/bin/sh'}},['gidnumber'])
schemas['ScimAccountExtension'] = obj({'legal_name':{'type':['string','null']},'valid_from':nullable_date,'expires_at':nullable_date,'posix':{'$ref':'#/components/schemas/ScimPosix'},'ssh_public_keys':{'type':'object','maxProperties':64,'additionalProperties':{'type':'string','maxLength':16383},'description':'Complete labeled key map; empty removes source-owned keys.'},'unix_password':{'type':['string','null'],'maxLength':4096,'writeOnly':True,'description':'Bounded encoded machine-password hash, or null for removal. Omitted/yielded values remain unchanged.'}})
schemas['ScimAccountExtension']['properties']['primary_password']={'type':['string','null'],'maxLength':4096,'writeOnly':True,'description':'Migration-only single-factor primary hash, or null to revoke the imported credential. Never grants MFA assurance.'}
schemas['ScimGroupExtension'] = obj({'description':{'type':['string','null']},'posix':{'$ref':'#/components/schemas/ScimPosix'}})
schemas['ScimUser'] = obj({'schemas':{'type':'array','items':text},'externalId':text,'userName':text,'displayName':text,'emails':{'type':'array','items':obj({'value':text,'primary':{'type':'boolean'}},['value'])},'active':{'type':'boolean'},'urn:dgp:params:scim:schemas:extension:1.0:Account':{'$ref':'#/components/schemas/ScimAccountExtension'}},['schemas','externalId'])
schemas['ScimGroup'] = obj({'schemas':{'type':'array','items':text},'externalId':text,'displayName':text,'members':{'type':'array','items':obj({'value':uuid},['value'])},'urn:dgp:params:scim:schemas:extension:1.0:Group':{'$ref':'#/components/schemas/ScimGroupExtension'}},['schemas','externalId'])
for name,core,extension in [('ScimUser','User','Account'),('ScimGroup','Group','Group')]:
 core_uri='urn:ietf:params:scim:schemas:core:2.0:'+core
 schemas[name]['properties']['schemas']={'type':'array','items':{'type':'string','enum':[core_uri,'urn:dgp:params:scim:schemas:extension:1.0:'+extension]},'contains':{'const':core_uri}}
route('/scim/v2/Bulk','post','Atomic source-scoped SCIM batch and checkpoint',obj({'schemas':{'type':'array','items':text},'batch_id':uuid,'from_state':{'type':'integer'},'to_state':{'type':'string','maxLength':65536},'Operations':{'type':'array','maxItems':1000,'items':obj({'method':{'type':'string','enum':['PUT','DELETE']},'path':text,'data':{'oneOf':[{'$ref':'#/components/schemas/ScimUser'},{'$ref':'#/components/schemas/ScimGroup'},{'type':'null'}]}},['method','path'])}},['schemas','batch_id','from_state','to_state','Operations']))
for endpoint in ['/scim/v2/SyncState','/scim/v2/Bulk']:
 paths[endpoint]=paths.pop('/api/v1'+endpoint)
 for operation in paths[endpoint].values(): operation['security']=[{'syncToken':[]}]
route('/self/identify','post','Start reciprocal identity verification with a selected person',obj({'person':uuid},['person']),status='201')
route('/self/identify/{id}','get','Inspect live identity verification state')
route('/self/identify/{id}','delete','Cancel identity verification',status='204')
for action in ['accept','confirm']:
 route('/self/identify/{id}/'+action,'post','Verify the reciprocal '+action+' code',obj({'code':{'type':'string','pattern':'^[0-9]{8}$','writeOnly':True}},['code']))
route('/self/device-invitations','post','Own elevated interactive session issues an add-only enrollment link and local QR, valid at most 15 minutes',status='201')
route('/system/entries/reload','post','Re-read configured local assertion files with elevated platform authority')
route('/system/attestation','get','List approved manufacturer trust profile metadata')
route('/system/attestation','post','Import canonical fido-mds-tool CA and model trust (maximum 1 MiB)',obj({'name':text,'trust':{'type':'object'}},['name','trust']),status='201')
route('/system/attestation/{name}','get','Inspect public manufacturer roots and allowed models')
route('/system/attestation/{name}','put','Replace trust under its original revision',obj({'revision':{'type':'integer'},'trust':{'type':'object'}},['revision','trust']))
route('/system/attestation/{name}','delete','Withdraw trust immediately from credentials and sessions',status='204')
paths['/api/v1/system/attestation/{name}']['delete']['parameters'].append({'name':'revision','in':'query','required':True,'schema':{'type':'integer'}})
route('/credential-updates/current/password-feedback','post','Private account-scoped password guidance without staging; limited to 30 previews per minute',obj({'password':{'type':'string','writeOnly':True},'purpose':{'type':'string','enum':['primary','single_factor','unix']}},['password','purpose']),edit=True)
doc={'openapi':'3.1.0','info':{'title':'DGP Directory API','version':'0.1.0','description':'Versioned directory API. Sessions start read-only; reauthenticate with the original credential before writes. Personal data is projected according to current roles.'},'servers':[{'url':'/'}],'security':[{'bearer':[]},{'sessionCookie':[]}],'paths':paths,'components':{'securitySchemes':{'syncToken':{'type':'http','scheme':'bearer','description':'Dedicated syn_ source token; no directory or browser authority'},'oauthAccessToken':{'type':'http','scheme':'bearer','description':'OIDC access token, distinct from directory API tokens'},'bearer':{'type':'http','scheme':'bearer'},'sessionCookie':{'type':'apiKey','in':'cookie','name':'__Host-dgp-session'},'credentialUpdate':{'type':'apiKey','in':'header','name':'X-DGP-Credential-Update'}},'schemas':schemas}}
Path('docs/openapi.json').write_text(json.dumps(doc,indent=2)+'\n')
