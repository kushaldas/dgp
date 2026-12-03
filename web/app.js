/* DGP portal: bearer secrets stay in Secure HttpOnly cookies; edit tokens stay in memory. */
'use strict';
const $ = id => document.getElementById(id);
let adminReturn = location.pathname === '/ui/admin';
let oauthDeviceReturn = location.pathname === '/ui/device';
let session = null, profile = null, editToken = null, dirty = false, loginStep = 'name', reauth = false;
// The authorization request must establish its continuation before sign-in.
// Otherwise a fast submit can incorrectly return a federated user to the portal.
if (location.pathname === '/ui/oauth2') $('login-submit').disabled = true;
const api = async (path, method = 'GET', body, editing = false) => {
  const headers = { 'Content-Type': 'application/json' };
  if (editing) headers['X-DGP-Credential-Update'] = editToken;
  const response = await fetch('/api/v1' + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) { const result = await response.json().catch(() => ({})); throw new Error(result.error || 'The request could not be completed.'); }
  return response.status === 204 ? null : response.json();
};
const inform = text => { $('notice').textContent = text; $('error').hidden = true; };
const action = fn => async event => {
  event?.preventDefault(); $('error').hidden = true;
  const button = event?.submitter || (event?.currentTarget?.tagName === 'BUTTON' ? event.currentTarget : null);
  const editing = event?.currentTarget?.closest?.('#editor');
  const administering = event?.currentTarget?.closest?.('#admin-view');
  if (administering) $('admin-all').disabled = true;
  if (editing) $('credential-fields').disabled = true;
  if (button) button.disabled = true;
  try { await fn(event); } catch (error) { if (event?.currentTarget?.id === 'login-form') { loginStep = 'name'; $('username').disabled = false; $('otp-step').hidden = true; $('password-step').hidden = true; $('login-password').value = ''; $('login-code').value = ''; $('login-submit').textContent = 'Continue'; } $('error').textContent = error.message; $('error').hidden = false; }
  finally { if (button) button.disabled = false; if (editing) $('credential-fields').disabled = false; if (administering) $('admin-all').disabled = false; }
};
function show(name) { for (const id of ['signin', 'account', 'reset', 'editor', 'recovery', 'signup', 'oauth-consent', 'oauth-device']) $(id).hidden = id !== name; }
function row(title, detail, buttonText, callback) {
  const wrapper = document.createElement('div'); wrapper.className = 'row';
  const text = document.createElement('div'), label = document.createElement('strong'), sub = document.createElement('small');
  label.textContent = title; sub.textContent = detail; text.append(label, sub); wrapper.append(text);
  if (buttonText) { const button = document.createElement('button'); button.textContent = buttonText; button.onclick = action(callback); wrapper.append(button); }
  return wrapper;
}
function bytes(value) { return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
function encoded(value) { return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
async function registerPasskey(challenge) {
  const options = challenge.publicKey;
  options.challenge = bytes(options.challenge); options.user.id = bytes(options.user.id);
  if (options.excludeCredentials) options.excludeCredentials.forEach(c => c.id = bytes(c.id));
  const credential = await navigator.credentials.create({ publicKey: options });
  return { id: credential.id, rawId: encoded(credential.rawId), type: credential.type, response: { attestationObject: encoded(credential.response.attestationObject), clientDataJSON: encoded(credential.response.clientDataJSON), transports: credential.response.getTransports?.() || [] }, extensions: credential.getClientExtensionResults() };
}
async function authenticatePasskey(challenge) {
  const options = challenge.publicKey; options.challenge = bytes(options.challenge);
  if (options.allowCredentials) options.allowCredentials.forEach(c => c.id = bytes(c.id));
  const credential = await navigator.credentials.get({ publicKey: options });
  return { id: credential.id, rawId: encoded(credential.rawId), type: credential.type, response: { authenticatorData: encoded(credential.response.authenticatorData), clientDataJSON: encoded(credential.response.clientDataJSON), signature: encoded(credential.response.signature), userHandle: credential.response.userHandle ? encoded(credential.response.userHandle) : null }, extensions: credential.getClientExtensionResults() };
}
async function signedIn() {
  session = await api('/auth/session');
  if (oauthFlow) { await processOAuth(await oauthRequest('/resume', {flow:oauthFlow})); return; }
  if (oauthDeviceReturn) {
    if (!session.person) throw new Error('Sign in with your own account to authorize a device.');
    profile = await api('/persons/' + session.person);
    $('oauth-device-account').textContent = 'Signed in as ' + profile.name;
    $('login-password').value = ''; $('login-code').value = ''; showOAuthDevice(); return;
  }
  history.replaceState(null, '', '/ui');
  if (!session.person) throw new Error('Use a named account to access the portal.');
  profile = await api('/persons/' + session.person);
  $('navigation').hidden = false; reauth = false; loginStep = 'name';
  $('login-password').value = ''; $('login-code').value = '';
  $('otp-step').hidden = true; $('password-step').hidden = true; $('credential-choice').hidden = true;
  $('username').disabled = false; $('login-submit').textContent = 'Continue';
  $('privilege').textContent = session.writable ? 'Changes enabled' : 'Read-only session';
  $('elevate').hidden = session.writable;
  $('admin-nav').hidden = !adminEnabled();
  await view(adminReturn ? 'admin' : 'profile');
}
async function view(name) {
  if (dirty) throw new Error('Commit or cancel your credential changes before leaving the editor.');
  if (name === 'admin' && !adminEnabled()) { name='profile'; inform('Experimental administration is not enabled for this account.'); }
  adminReturn = name === 'admin';
  history.replaceState(null, '', adminReturn ? '/ui/admin' : '/ui');
  show('account');
  $('app-password-value').textContent = ''; $('app-password-result').hidden = true;
  dismissDevice();
  clearVerification();
  $('radius-value').textContent = ''; $('radius-result').hidden = true;
  for (const section of ['profile', 'credentials', 'sessions', 'applications', 'identify', 'admin']) $(section + '-view').hidden = section !== name;
  $('account-title').textContent = name[0].toUpperCase() + name.slice(1);
  if (name === 'admin') {
    $('account-title').textContent='Administration'; await adminLoad();
  } else if (name === 'identify') {
    $('account-title').textContent='Verify identity';
  } else if (name === 'applications') {
    const apps = await api('/applications'); $('application-list').replaceChildren();
    for (const app of apps) { const item = row(app.display_name, app.name); const link = document.createElement('a'); link.href = app.url; link.textContent = 'Open application'; item.append(link); $('application-list').append(item); }
  } else if (name === 'profile') {
    $('profile-name').value = profile.name; $('display-name').value = profile.display_name; $('legal-name').value = profile.legal_name || ''; $('mail').value = (profile.mail || []).join('\n');
    const names = session.roles.includes('idm_people_self_name_write') || session.roles.includes('idm_people_admins');
    const mail = session.roles.includes('idm_people_self_mail_write') || session.roles.includes('idm_people_admins');
    for (const id of ['profile-name', 'legal-name']) $(id).disabled = !session.writable || !names;
    $('display-name').disabled = !session.writable; $('mail').disabled = !session.writable || !mail; $('profile-save').disabled = !session.writable;
  } else if (name === 'credentials') {
    const source = await api('/persons/' + session.person + '/sync');
    $('source-credentials').hidden = !source?.credential_portal;
    if (source?.credential_portal) $('source-credential-link').href = source.credential_portal;
    const credentials = await api('/persons/' + session.person + '/credentials'); $('credential-list').replaceChildren();
    for (const credential of credentials) $('credential-list').append(row(credential.label, credential.kind + (credential.uuid === session.credential ? ' · This session' : ''), null));
    const fields = source?.yield_attributes;
    $('edit-credentials').disabled = !session.writable || (fields && !fields.some(field => ['passkeys','primary_password','ssh_public_keys','unix_password'].includes(field)));
    $('invite-device').disabled = !session.writable || (fields && !fields.some(field => ['passkeys','primary_password'].includes(field)));
    await applicationPasswords(!fields || fields.includes('application_passwords'));
    $('generate-radius').disabled = !session.writable || (fields && !fields.includes('radius_secret')); $('delete-radius').disabled = $('generate-radius').disabled;
  } else {
    const sessions = await api('/persons/' + session.person + '/sessions'); $('session-list').replaceChildren();
    for (const item of sessions.filter(s => !s.revoked_at)) $('session-list').append(row(item.uuid === session.session ? 'This session' : 'Account session', 'Expires ' + new Date(item.expires_at).toLocaleString(), session.writable ? 'Revoke' : null, async () => { await api('/persons/' + session.person + '/sessions/' + item.uuid, 'DELETE'); if (item.uuid === session.session) location.assign('/ui'); else await view('sessions'); }));
  }
}
$('login-form').onsubmit = action(async () => {
  let result;
  if (loginStep === 'totp') { result = await api('/auth/totp', 'POST', { code: $('login-code').value.trim() }); $('login-code').value = ''; }
  else if (loginStep === 'password') { await api('/auth/password', 'POST', { password: $('login-password').value }); await signedIn(); return; }
  else { result = await api('/auth/start', 'POST', { name: $('username').value, credential: loginStep === 'choose' ? $('credential-select').value : null, reauth, continuation: oauthFlow ? {route:'oauth',oauth_flow:oauthFlow} : {route:oauthDeviceReturn ? 'device' : adminReturn ? 'admin' : 'portal'} }); }
  loginStep = result.step;
  if (loginStep === 'federated') { location.assign(result.challenge.authorization_url); return; }
  if (loginStep === 'choose') { $('credential-select').replaceChildren(...result.credentials.map(c => new Option(c.label + ' (' + c.kind + ')', c.uuid))); $('credential-choice').hidden = false; }
  if (loginStep === 'totp') { $('username').disabled = true; $('credential-choice').hidden = true; $('otp-step').hidden = false; $('login-code').focus(); }
  if (loginStep === 'password') { $('username').disabled = true; $('credential-choice').hidden = true; $('otp-step').hidden = true; $('password-step').hidden = false; $('login-password').focus(); $('login-submit').textContent = reauth ? 'Enable changes' : 'Sign in'; }
  if (loginStep === 'passkey') { await api('/auth/passkey', 'POST', await authenticatePasskey(result.challenge)); await signedIn(); }
});
$('elevate').onclick = action(async () => { reauth = true; loginStep = 'name'; show('signin'); $('username').value = profile.name; inform('Authenticate again with the same credential to enable changes.'); });
$('logout').onclick = action(async () => { await api('/auth/logout', 'POST'); location.assign('/ui'); });
document.querySelectorAll('[data-view]').forEach(button => button.onclick = action(() => view(button.dataset.view)));
$('profile-form').onsubmit = action(async () => {
  profile = await api('/persons/' + profile.uuid + '?revision=' + profile.revision, 'PUT', { name: $('profile-name').value, display_name: $('display-name').value, legal_name: $('legal-name').value || null, mail: $('mail').value.split('\n').map(s => s.trim()).filter(Boolean), valid_from: profile.valid_from, expires_at: profile.expires_at });
  inform('Profile saved.');
});
async function editor(token) { editToken = token; dirty = false; show('editor'); await refreshEdits(); }
// Build credential controls using text nodes and explicit labels only.
function credentialControls(item, mutable) {
  const wrapper = row(item.label, item.kind);
  if (!mutable) return wrapper;
  const controls = document.createElement('div');
  const button = (text, callback) => { const b=document.createElement('button'); b.type='button'; b.textContent=text; b.onclick=action(callback); controls.append(b); };
  const field = (text, type, value='') => { const label=document.createElement('label'), input=document.createElement('input'); label.textContent=text; input.type=type; input.value=value; input.maxLength=128; if(type==='password') input.autocomplete='new-password'; label.append(input); controls.append(label); return input; };
  const name=field('Replacement label','text',item.label);
  button('Stage label', async () => { await api('/credential-updates/current/label','PUT',{credential:item.uuid,label:name.value},true); await refreshEdits(); });
  if(item.kind==='mfa' || item.kind==='password') {
    const password=field('Replacement password','password');
    attachPasswordFeedback(password, item.kind==='password' ? 'single_factor' : 'primary');
    button('Stage password', async () => { await api('/credential-updates/current/password','PUT',{credential:item.uuid,password:password.value},true); password.value=''; await refreshEdits(); });
  }
  if(item.kind==='mfa') {
    button('Generate recovery codes', async () => { const result=await api('/credential-updates/current/recovery-codes','POST',{credential:item.uuid},true); $('recovery-values').textContent=result.recovery_codes.join('\n'); $('recovery-codes').hidden=false; await refreshEdits(); });
    button('Revoke recovery codes', async () => { await api('/credential-updates/current/recovery-codes','DELETE',{credential:item.uuid},true); $('recovery-values').textContent=''; $('recovery-codes').hidden=true; await refreshEdits(); });
  }
  button('Remove', async () => { await api('/credential-updates/current/remove','POST',{credential:item.uuid},true); await refreshEdits(); });
  wrapper.append(controls); return wrapper;
}

async function refreshEdits() {
  const state = await api('/credential-updates/current', 'GET', undefined, true); dirty = state.unsaved || state.pending;
  $('edit-state').textContent = dirty ? 'You have unsaved changes. Commit them when you are ready.' : 'Changes are saved only when you commit them.';
  $('pending-list').replaceChildren();
  for (const addition of state.add) $('pending-list').append(row('Add ' + addition.label, addition.kind, 'Undo', async () => { await api('/credential-updates/current/remove', 'POST', { credential: addition.uuid }, true); await refreshEdits(); }));
  for (const removal of state.remove) $('pending-list').append(row('Remove credential', removal));
  $('existing-credentials').replaceChildren();
  for (const item of state.existing.filter(item => !state.remove.includes(item.uuid))) $('existing-credentials').append(credentialControls(item, state.allowed_fields.includes(item.kind.includes('passkey') ? 'passkeys' : 'primary_password')));
  for (const change of state.changes) { const details=[]; if(change.label!==null) details.push('Label: '+change.label); if(change.password) details.push('Password replacement'); if(change.recovery_codes!==null) details.push(change.recovery_codes+' recovery codes'); $('pending-list').append(row('Update credential', details.join('; '))); }
  $('ssh-existing').replaceChildren();
  for (const item of state.ssh_existing.filter(item => !state.ssh.some(change => change.label === item.label))) $('ssh-existing').append(row(item.label, item.fingerprint, 'Remove', async () => { await api('/credential-updates/current/ssh', 'PUT', {label:item.label,public_key:null}, true); await refreshEdits(); }));
  for (const item of state.ssh) $('pending-list').append(row((item.remove ? 'Remove SSH key ' : 'Set SSH key ') + item.label, 'Saved when you commit'));
  if (state.unix_password) $('pending-list').append(row(state.unix_password === 'set' ? 'Set machine password' : 'Remove machine password', 'Saved when you commit'));
  $('passkey-section').hidden = !state.allowed_fields.includes('passkeys');
  $('passkey-attested').checked = state.attestation_required || (state.attestation_available && $('passkey-attested').checked);
  $('passkey-attested').disabled = state.attestation_required || !state.attestation_available;
  $('attestation-help').textContent = state.attestation_required ? (state.attestation_available ? 'Your account requires an approved hardware authenticator.' : 'No approved models are available. Contact your administrator.') : (state.attestation_available ? 'Choose this option to prove the manufacturer and model of your security key.' : 'Any compatible passkey can be used.');
  $('mfa-section').hidden = !state.allowed_fields.includes('primary_password');
  $('ssh-section').hidden = state.addition_only || !state.allowed_fields.includes('ssh_public_keys');
  $('unix-password-section').hidden = state.addition_only || !state.posix || !state.allowed_fields.includes('unix_password');
  if (state.addition_only) $('edit-state').textContent = dirty ? 'Your new credential is ready to save. Existing credentials will be kept.' : 'Add a credential for this device. Existing credentials will be kept.';
  $('commit').disabled = !state.unsaved || state.pending;
}
$('recovery-form').onsubmit = action(async () => { await api('/auth/recovery', 'POST', {mail:$('recovery-mail').value}); $('recovery-mail').value=''; inform('If this address is eligible, a recovery email will arrive shortly.'); });
$('signup-form').onsubmit = action(async () => { await api('/auth/signup', 'POST', {name:$('signup-name').value,display_name:$('signup-display').value,mail:$('signup-mail').value}); inform('If this account can be created, a verification email will arrive shortly.'); });
$('reset-form').onsubmit = action(async () => { const result = await api('/credential-updates', 'POST', { reset_token: $('reset-token').value.trim() }); $('reset-token').value = ''; await editor(result.token); });
$('edit-credentials').onclick = action(async () => {
  const result = await api('/persons/' + session.person + '/credential-updates', 'POST'); await editor(result.token);
});
$('ssh-form').onsubmit = action(async () => { await api('/credential-updates/current/ssh', 'PUT', {label:$('ssh-label').value, public_key:$('ssh-public-key').value}, true); $('ssh-public-key').value = ''; await refreshEdits(); });
$('unix-password-form').onsubmit = action(async () => { await api('/credential-updates/current/unix-password', 'PUT', {password:$('unix-password').value}, true); $('unix-password').value = ''; $('unix-password-feedback').textContent = ''; await refreshEdits(); });
$('remove-unix-password').onclick = action(async () => { await api('/credential-updates/current/unix-password', 'PUT', {password:null}, true); await refreshEdits(); });
$('passkey-form').onsubmit = action(async () => { const challenge = await api('/credential-updates/current/passkey/start', 'POST', { label: $('passkey-label').value, attested: $('passkey-attested').checked }, true); dirty = true; const response = await registerPasskey(challenge); await api('/credential-updates/current/passkey/finish', 'POST', response, true); await refreshEdits(); });
$('mfa-form').onsubmit = action(async () => { const result = await api('/credential-updates/current/mfa/start', 'POST', { label: $('mfa-label').value, password: $('new-password').value }, true); $('new-password').value = ''; $('new-password-feedback').textContent = ''; $('totp-secret').textContent = result.secret; $('totp-uri').href = result.uri; $('totp-setup').hidden = false; await refreshEdits(); });
$('totp-proof').onsubmit = action(async () => { const result = await api('/credential-updates/current/mfa/finish', 'POST', { code: $('enroll-code').value.trim() }, true); $('enroll-code').value = ''; $('totp-setup').hidden = true; $('totp-secret').textContent = ''; $('totp-uri').removeAttribute('href'); $('recovery-values').textContent = result.recovery_codes.join('\n'); $('recovery-codes').hidden = false; await refreshEdits(); });
$('commit').onclick = action(async () => { const result=await api('/credential-updates/current/commit', 'POST', undefined, true); dirty = false; editToken = null; $('recovery-values').textContent = ''; $('recovery-codes').hidden = true; if (result.reauth_required) { session=null; profile=null; $('navigation').hidden=true; reauth=false; loginStep='name'; $('username').disabled=false; $('credential-choice').hidden=true; $('otp-step').hidden=true; $('password-step').hidden=true; $('login-submit').textContent='Continue'; } if (session) await signedIn(); else show('signin'); inform('Credentials saved. You can now sign in.'); });
$('cancel-edit').onclick = action(async () => { await api('/credential-updates/current', 'DELETE', undefined, true); dirty = false; editToken = null; $('recovery-values').textContent = ''; $('recovery-codes').hidden = true; if (session) await view('credentials'); else show('reset'); inform('Changes cancelled.'); });
let enrollmentBusy = false;
async function openEnrollmentLink() {
  const signup = location.pathname.startsWith('/ui/signup');
  if (!signup && !location.pathname.startsWith('/ui/reset')) return;
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  if (!token) return;
  history.replaceState(null, '', signup ? '/ui/signup' : '/ui/reset');
  if (dirty || enrollmentBusy) throw new Error('Finish or cancel your current credential changes before opening another enrollment link.');
  enrollmentBusy = true;
  try {
    const reset = signup ? (await api('/auth/signup/verify', 'POST', {token})).reset_token : token;
    const result = await api('/credential-updates', 'POST', {reset_token:reset});
    await editor(result.token);
  } finally { enrollmentBusy = false; }
}
// Authorization state stays in memory; the server binds login tickets to an
// HttpOnly cookie and consent tickets to the exact authenticated session.
let oauthFlow = null, consentFlow = null;
async function oauthRequest(path, body) {
  const response = await fetch('/oauth2' + path, {method:body ? 'POST' : 'GET', headers:body ? {'Content-Type':'application/json'} : {}, body:body ? JSON.stringify(body) : undefined, credentials:'same-origin', cache:'no-store'});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error_description || result.error || 'Application access failed.');
  return result;
}
async function processOAuth(result) {
  if (result.redirect_uri) { location.assign(result.redirect_uri); return; }
  if (result.login_required) { oauthFlow=result.flow; $('login-submit').disabled=false; show('signin'); inform('Sign in to continue to the application.'); return; }
  if (result.consent_required) {
    oauthFlow=null; consentFlow=result.flow; show('oauth-consent');
    // A federated RP is named by its own signed metadata and identified by its
    // entity ID; never present it under the local template's display name.
    $('oauth-application').textContent=result.federated ? (result.client_name || result.client_id) : result.application; $('oauth-client-id').textContent=result.client_id;
    $('oauth-federation').hidden=!result.federated; $('oauth-federation-op').textContent=result.application;
    $('oauth-scopes').replaceChildren(...result.scopes.map(scope => { const item=document.createElement('li'); item.textContent=scope; return item; }));
  }
}
$('oauth-approve').onclick=action(async()=>processOAuth(await oauthRequest('/consent',{flow:consentFlow,approve:true})));
$('oauth-deny').onclick=action(async()=>processOAuth(await oauthRequest('/consent',{flow:consentFlow,approve:false})));
window.addEventListener('hashchange', action(openEnrollmentLink));
window.addEventListener('beforeunload', event => { if (dirty) { event.preventDefault(); event.returnValue = ''; } });
(async () => {
  try { const response = await fetch('/branding', {cache:'no-store'}); if (response.ok) { const brand = await response.json(); document.querySelector('.brand').textContent = brand.display_name; document.title = brand.display_name + ' | Identity directory'; if (brand.has_image) { $('brand-image').src = '/branding/image'; $('brand-image').hidden = false; } } } catch { /* Sign-in remains available if presentation settings cannot be fetched. */ }
  try { const features = await api('/auth/features'); $('recovery-link').hidden = !features.recovery; $('signup-link').hidden = !features.signup; } catch { /* Public forms remain optional. */ }
  if (location.pathname === '/ui/oauth2') {
    const resume = new URLSearchParams(location.hash.slice(1)).get('resume');
    if (resume) history.replaceState(null, '', '/ui/oauth2');
    await action(async()=>processOAuth(await (resume ? oauthRequest('/resume',{flow:resume}) : oauthRequest('/authorise'+location.search))))();
  }
  else if (location.pathname.startsWith('/ui/recovery')) { show('recovery'); }
  else if (location.pathname.startsWith('/ui/signup') || location.pathname.startsWith('/ui/reset')) {
    show(location.pathname.startsWith('/ui/signup') ? 'signup' : 'reset');
    await action(openEnrollmentLink)();
  }
  else { try { await signedIn(); } catch { show('signin'); } }
})();

// Generated application passwords are displayed only in memory until dismissed.
let applicationPasswordsMutable = true;
async function applicationPasswords(mutable = applicationPasswordsMutable) {
  applicationPasswordsMutable = mutable;
  const data = await api('/self/application-passwords'); $('app-password-list').replaceChildren();
  $('password-application').replaceChildren(...data.applications.map(app => new Option(app.display_name, app.name)));
  for (const item of data.items) $('app-password-list').append(row(item.label, item.application, session.writable && mutable ? 'Revoke password' : null, async () => { await api('/self/application-passwords/' + item.uuid, 'DELETE'); await applicationPasswords(); }));
  for (const id of ['password-application','app-password-label','generate-app-password']) $(id).disabled = !session.writable || !mutable || data.applications.length === 0;
}
$('app-password-form').onsubmit = action(async () => {
  const credential = await api('/self/application-passwords', 'POST', {application:$('password-application').value,label:$('app-password-label').value});
  await applicationPasswords(); $('app-password-label').value = '';
  $('app-password-value').textContent = credential.password; $('app-password-result').hidden = false;
});
$('dismiss-app-password').onclick = () => { $('app-password-value').textContent = ''; $('app-password-result').hidden = true; };

// Network secrets are retrieved only on explicit request and cleared on navigation.
for (const [id, method] of [['show-radius','GET'],['generate-radius','POST']]) $(id).onclick = action(async () => {
  const result = await api('/persons/' + session.person + '/radius', method);
  $('radius-value').textContent = result.secret; $('radius-result').hidden = false;
});
$('dismiss-radius').onclick = () => { $('radius-value').textContent = ''; $('radius-result').hidden = true; };
$('delete-radius').onclick = action(async () => {
  await api('/persons/' + session.person + '/radius', 'DELETE'); $('dismiss-radius').click(); inform('Network secret deleted.');
});

// Invitation capabilities stay in this view and are discarded when it closes.
function dismissDevice() {
  $('device-invitation').hidden = true;
  $('device-link').removeAttribute('href'); $('device-link').textContent = '';
  $('device-qr').removeAttribute('src'); $('device-expiry').textContent = '';
}
$('invite-device').onclick = action(async () => {
  const invitation = await api('/self/device-invitations', 'POST');
  $('device-link').href = invitation.url; $('device-link').textContent = invitation.url;
  $('device-qr').src = 'data:image/svg+xml;base64,' + btoa(invitation.qr_svg);
  $('device-expiry').textContent = 'Expires ' + new Date(invitation.expires_at).toLocaleString();
  $('device-invitation').hidden = false;
});
$('dismiss-device').onclick = dismissDevice;

// Verification codes stay in page memory and are cleared when leaving this view.
let verificationId=null;
function clearVerification() {
  verificationId=null; $('identify-share').textContent=''; $('identify-code').value=''; $('identify-return').value=''; $('identify-result').hidden=true; $('identify-confirm').hidden=true; $('identify-secret').hidden=true;
}
function showVerification(result, initiating) {
  verificationId=result.uuid; $('identify-current').textContent=result.uuid;
  $('identify-peer').textContent=result.person.spn+' ('+result.person.uuid+')';
  $('identify-deadline').textContent=result.expires_at ? 'Expires '+new Date(result.expires_at).toLocaleTimeString() : 'Expires five minutes after the invitation was created.';
  $('identify-share').textContent=result.code; $('identify-secret').hidden=false;
  $('identify-confirm').hidden=!initiating; $('identify-result').hidden=false;
  $('identify-state').textContent=initiating ? 'Waiting for the other person to respond.' : 'Their account is shown above. Send back your code and wait for confirmation.';
}
$('identify-start').onsubmit=action(async()=>{
  const name=$('identify-person').value.trim().toLowerCase();
  const result=await api('/persons?q='+encodeURIComponent(name)+'&limit=100');
  const person=result.items.find(p=>p.name===name);
  if(!person)throw new Error('Account not found. Enter the exact account name.');
  showVerification(await api('/self/identify','POST',{person:person.uuid}),true);
});
$('identify-accept').onsubmit=action(async()=>{
  const id=$('identify-id').value.trim(); if(!/^[a-f0-9-]{36}$/i.test(id))throw new Error('Enter the verification UUID.');
  const code=$('identify-code').value; $('identify-code').value='';
  showVerification(await api('/self/identify/'+id+'/accept','POST',{code}),false);
});
async function refreshVerification() {
  if(!verificationId)return;
  const result=await api('/self/identify/'+verificationId);
  const other=result.initiator.uuid===session.person ? result.recipient : result.initiator;
  $('identify-peer').textContent=other.spn+' ('+other.uuid+')';
  $('identify-state').textContent=result.confirmed ? 'Both identities are confirmed.' : result.accepted ? 'The first code was verified. Waiting for the return code.' : 'Waiting for the other person to respond.';
  if(result.confirmed){$('identify-share').textContent='';$('identify-secret').hidden=true;$('identify-confirm').hidden=true;}
}
$('identify-confirm').onsubmit=action(async()=>{
  const code=$('identify-return').value;$('identify-return').value='';
  await api('/self/identify/'+verificationId+'/confirm','POST',{code});await refreshVerification();
});
$('identify-refresh').onclick=action(refreshVerification);
$('identify-cancel').onclick=action(async()=>{if(verificationId)await api('/self/identify/'+verificationId,'DELETE');clearVerification();inform('Verification cancelled.');});

// The experimental view uses existing API permissions and original revision snapshots.
let adminEntry=null, adminAfter=null;
const adminKind=()=>$('admin-kind').value;
const adminBase=()=>adminKind()==='oauth2' ? '/system/oauth2' : '/'+adminKind();
const adminEnabled=()=>session?.roles.includes('idm_ui_enable_experimental_features');
function adminWritable(creating=false) {
  const roles={persons:'idm_people_admins',groups:'idm_group_admins',oauth2:'idm_oauth2_admins'};
  return session?.writable && (session.roles.includes(roles[adminKind()]) || (creating && adminKind()==='persons' && session.roles.includes('idm_people_on_boarding')));
}
function adminPath(entry) { return adminBase()+'/'+encodeURIComponent(adminKind()==='oauth2' ? entry.name : entry.uuid); }
async function adminLoad(more=false) {
  session=await api('/auth/session');
  $('admin-nav').hidden=!adminEnabled();
  if(!adminEnabled()){await view('profile');throw new Error('Experimental administration is not enabled for this account.');}
  const oauth=$('admin-kind').querySelector('[value="oauth2"]');oauth.disabled=!session.roles.includes('idm_oauth2_admins');
  if(oauth.disabled && adminKind()==='oauth2')$('admin-kind').value='persons';
  $('admin-create').disabled=!adminWritable(true);
  if(!more){adminAfter=null;$('admin-list').replaceChildren();}
  const result=await api(adminBase()+(adminKind()==='oauth2' ? '' : '?limit=50'+(adminAfter ? '&after='+encodeURIComponent(adminAfter) : '')));
  const items=Array.isArray(result) ? result : result.items;
  adminAfter=Array.isArray(result) ? null : result.next;
  for(const entry of items)$('admin-list').append(row(entry.name,entry.display_name || entry.description || entry.config?.display_name || '', 'Open',()=>adminOpen(entry)));
  $('admin-more').hidden=!adminAfter;
}
function adminShow(entry) {
  adminEntry=entry;
  $('federation-enrollment').hidden=true; $('federation-subject').value=''; $('federation-label').value='';
  const kind=adminKind(), creating=!entry;
  $('admin-reload-entry').hidden=creating;
  $('admin-details').hidden=false;$('admin-heading').textContent=creating ? 'Create entry' : 'Entry details';
  $('admin-identity').textContent=entry ? entry.uuid+' · Revision '+entry.revision : '';
  $('admin-access').textContent=adminWritable(creating) ? 'Changes enabled. Other settings are preserved.' : 'Read-only. Enable changes and use an account with the required directory role to edit.';
  $('admin-fields').disabled=!adminWritable(creating);
  $('admin-name').value=entry?.name || '';$('admin-name').disabled=!!entry && (kind==='oauth2' || !!entry.builtin);
  $('admin-display-label').textContent=kind==='groups' ? 'Description' : 'Display name';
  $('admin-display').required=kind!=='groups';$('admin-display').value=kind==='groups' ? entry?.description || '' : kind==='oauth2' ? entry?.config.display_name || '' : entry?.display_name || '';
  $('admin-person-fields').hidden=kind!=='persons';$('admin-legal').value=entry?.legal_name || '';
  $('admin-mail-fields').hidden=kind==='oauth2';$('admin-mail').value=(entry?.mail || []).join('\n');
  $('admin-oauth-fields').hidden=kind!=='oauth2';$('admin-landing').value=entry?.config?.landing_url || '';$('admin-redirects').value=(entry?.config?.redirect_uris || []).join('\n');
  $('admin-public').checked=entry?.config?.public || false;$('admin-public').disabled=!creating;
  $('admin-delete-name').value='';$('admin-delete-area').hidden=creating || !!entry.builtin;
  $('admin-delete').disabled=!adminWritable();$('admin-delete-name').disabled=!adminWritable();
}
async function adminOpen(entry) {
  adminShow(await api(adminPath(entry)));
  if (adminKind()==='persons' && session.roles.includes('idm_oauth2_account_admins')) {
    const providers=await api('/federation/providers');
    $('federation-provider').replaceChildren(...providers.map(provider=>new Option(provider.display_name+' ('+provider.issuer+')',provider.uuid)));
    $('federation-enrollment').hidden=false; $('federation-fields').disabled=!session.writable || !providers.length;
  }
}
$('federation-enrollment').onsubmit=action(async()=>{
  if (!adminEntry || adminKind()!=='persons') throw new Error('Open the person to enroll first.');
  await api('/persons/'+adminEntry.uuid+'/credentials/federated','POST',{provider:$('federation-provider').value,subject:$('federation-subject').value,label:$('federation-label').value});
  $('federation-subject').value=''; $('federation-label').value=''; inform('External sign-in enrolled for '+adminEntry.name+'.');
});
$('admin-kind').onchange=action(async()=>{$('admin-details').hidden=true;adminEntry=null;await adminLoad();});
$('admin-reload').onclick=action(()=>adminLoad());
$('admin-more').onclick=action(()=>adminLoad(true));
$('admin-create').onclick=action(()=>adminShow(null));
$('admin-form').onsubmit=action(async()=>{
  const kind=adminKind(),creating=!adminEntry;
  if(!adminWritable(creating))throw new Error('This session cannot make this change.');
  const lines=id=>$(id).value.split('\n').map(s=>s.trim()).filter(Boolean);
  let body;
  if(kind==='persons')body={name:$('admin-name').value,display_name:$('admin-display').value,legal_name:$('admin-legal').value || null,mail:lines('admin-mail'),valid_from:adminEntry?.valid_from || null,expires_at:adminEntry?.expires_at || null};
  else if(kind==='groups')body={name:$('admin-name').value,description:$('admin-display').value,mail:lines('admin-mail')};
  else {
    const config={...(adminEntry?.config || {public:$('admin-public').checked}),display_name:$('admin-display').value,landing_url:$('admin-landing').value || null,redirect_uris:lines('admin-redirects')};
    body=creating ? {name:$('admin-name').value,config} : {revision:adminEntry.revision,config};
  }
  const path=creating ? adminBase() : adminPath(adminEntry)+(kind==='oauth2' ? '' : '?revision='+adminEntry.revision);
  const result=await api(path,creating ? 'POST' : 'PUT',body);
  await adminLoad();adminShow(result);inform('Entry saved.');
});
$('admin-delete').onclick=action(async()=>{
  if(!adminEntry || !adminWritable() || $('admin-delete-name').value!==adminEntry.name)throw new Error('Enter the exact current entry name to confirm deletion.');
  await api(adminPath(adminEntry)+'?revision='+adminEntry.revision,'DELETE');
  adminEntry=null;$('admin-details').hidden=true;await adminLoad();inform('Entry deleted.');
});

$('admin-reload-entry').onclick=action(async()=>{if(adminEntry)await adminOpen(adminEntry);});

// Advisory previews use the same server policy as enrollment; secrets stay in memory.
let feedbackId = 0;
function attachPasswordFeedback(input, purpose) {
  const advice = document.createElement('small');
  advice.id = input.id ? input.id + '-feedback' : 'password-feedback-' + (++feedbackId);
  advice.setAttribute('aria-live', 'polite');
  input.setAttribute('aria-describedby', [input.getAttribute('aria-describedby'), advice.id].filter(Boolean).join(' '));
  input.after(advice);
  let timer, sequence = 0;
  input.addEventListener('input', () => {
    clearTimeout(timer);
    const generation = ++sequence, value = input.value, capability = editToken;
    advice.textContent = '';
    if (!value || !capability) return;
    if ([...value].length > 128) { advice.textContent = 'Use at most 128 characters.'; return; }
    timer = setTimeout(async () => {
      if (capability !== editToken || !input.isConnected || input.value !== value) return;
      try {
        const report = await api('/credential-updates/current/password-feedback', 'POST', {password:value,purpose}, true);
        if (generation !== sequence || capability !== editToken || !input.isConnected || input.value !== value) return;
        advice.textContent = report.valid ? 'This password meets the current requirements.' : [report.warning, ...report.suggestions].filter(Boolean).join(' ');
      } catch (error) {
        if (generation === sequence && capability === editToken && input.isConnected && input.value === value)
          advice.textContent = error.message;
      }
    }, 400);
  });
}
attachPasswordFeedback($('new-password'), 'primary');
attachPasswordFeedback($('unix-password'), 'unix');

// A URI may prefill a code, but lookup and approval each require a user gesture.
let oauthDeviceFlow = null;
function showOAuthDevice() {
  show('oauth-device');
  $('oauth-device-code').value = new URLSearchParams(location.search).get('user_code') || '';
  history.replaceState(null, '', '/ui/device');
}
$('oauth-device-code-form').onsubmit = action(async () => {
  oauthDeviceFlow = null;
  $('oauth-device-review').hidden = true;
  const result = await oauthRequest('/device/preview', {user_code:$('oauth-device-code').value});
  oauthDeviceFlow = result.flow;
  $('oauth-device-application').textContent = result.application;
  $('oauth-device-client').textContent = 'Client: ' + result.client_id;
  $('oauth-device-confirm-code').textContent = result.user_code;
  $('oauth-device-scopes').replaceChildren(...result.scopes.map(scope => { const li=document.createElement('li'); li.textContent=scope; return li; }));
  $('oauth-device-code-form').hidden = true;
  $('oauth-device-review').hidden = false;
});
async function decideOAuthDevice(approve) {
  if (!oauthDeviceFlow) throw new Error('Review the device code first.');
  $('oauth-device-review').disabled = true;
  try {
    await oauthRequest('/device/decision', {flow:oauthDeviceFlow,approve});
    oauthDeviceFlow = null;
    $('oauth-device-review').hidden = true;
    $('oauth-device-result').textContent = approve ? 'Device approved. Continue on your device.' : 'Request denied. No access was granted.';
  } finally { $('oauth-device-review').disabled = false; }
}
$('oauth-device-approve').onclick = action(() => decideOAuthDevice(true));
$('oauth-device-deny').onclick = action(() => decideOAuthDevice(false));
