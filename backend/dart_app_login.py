"""Run the ZIP's Dart login client for browser login.

The web worker owns encrypted persistence and the Android crypto equivalent;
the compiled Dart client owns API order, payloads, contexts, cookies and TOTP.
All credentials cross anonymous pipes only. No phone or local PC is involved.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mobile_session import normalize_mobile_session
from storage import read_json, write_json

ROOT = Path(__file__).resolve().parent


def _json(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()


def _url(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


def device_identity(state):
    """Same secp256r1/DER signatures and nested USDID JWS as MainActivity.kt."""
    if not state.get('private_key'):
        key = ec.generate_private_key(ec.SECP256R1())
        state.update(private_key=key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
            registered=False)
    key = serialization.load_pem_private_key(state['private_key'].encode(), password=None)
    for name in ('uuid', 'phone', 'usdid'):
        state.setdefault(name, str(uuid.uuid4()))
    state.setdefault('android', 'android-' + uuid.uuid4().hex[:16])
    public = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    now = int(time.time())
    protected = _url(_json({'typ': 'JWT', 'alg': 'ES256',
        'kid': _url(hashlib.sha256(public.encode()).digest()),
        'aid': '567067343352427', 'ver': '1'}))
    payload = _url(_json({'sub': state['usdid'], 'iat': now,
        'aud': '567067343352427', 'exp': now + 3600, 'pub': public, 'alg': 'ES256'}))
    def sign(value):
        return _url(key.sign(value.encode(), ec.ECDSA(hashes.SHA256())))
    token = {'payload': payload, 'signatures': [{'protected': protected,
        'signature': sign(protected + '.' + payload)}]}
    part = f"{state['usdid']}.{now + 3600}"
    return {'registered': str(bool(state.get('registered'))).lower(),
        **{k: state[k] for k in ('uuid', 'phone', 'android')},
        'registration': _url(_json(token)), 'usdidHeader': part + '.' + sign(part)}


def encrypt_password(password, public_key, key_id):
    """Android RSA/PKCS1 + AES-256-GCM password envelope, including UTF-8."""
    key_id = int(key_id)
    if not 0 <= key_id <= 255:
        raise ValueError('Invalid encryption key ID')
    decoded = base64.b64decode(public_key, validate=True)
    public = (serialization.load_pem_public_key(decoded) if b'BEGIN PUBLIC KEY' in decoded
        else serialization.load_der_public_key(decoded))
    key, iv = os.urandom(32), os.urandom(12)
    wrapped = public.encrypt(key, padding.PKCS1v15())
    timestamp = str(int(time.time()))
    encrypted = AESGCM(key).encrypt(iv, password.encode('utf-8'), timestamp.encode())
    envelope = bytes([1, key_id]) + iv + struct.pack('<H', len(wrapped))
    envelope += wrapped + encrypted[-16:] + encrypted[:-16]
    return '#PWD_INSTAGRAM:4:' + timestamp + ':' + base64.b64encode(envelope).decode()


def handoff_settings(handoff, existing=None):
    """Save the confirmed Dart session in the existing server action format.

    No extra request or second login is made during this local conversion.
    """
    import instagram_login_apk as core
    data = normalize_mobile_session(handoff)
    client = core.configure_client(core.load_client_class(),
        Path('/nonexistent/new-session'), Path('/nonexistent/legacy'), 30)
    try:
        if existing:
            client.set_settings(existing)
        uuids = client.get_settings()['uuids']
        uuids.update(uuid=data['device']['uuid'], phone_id=data['device']['phone'],
            android_device_id=data['device']['android'])
        client.set_uuids(uuids)
        client.set_usdid_settings({})
        client.private.cookies.clear()
        client.authorization_data = {'ds_user_id': data['user_id'], 'sessionid': data['sessionid']}
        client.mid = data['mid']
        client.set_ig_www_claim(data['claim'])
        client.set_ig_u_rur(data['rur'])
        for name, value in {'sessionid': data['sessionid'], 'ds_user_id': data['user_id'],
                'mid': data['mid'], 'csrftoken': data['csrf']}.items():
            if value:
                client.private.cookies.set(name, value, domain='.instagram.com', path='/')
        result = client.get_settings()
        result['_local_login_username'] = data['username']
        result['_dart_app_login'] = 1
        return result
    finally:
        client.private.close()
        client.public.close()


def legacy_snapshot(settings, handle):
    owner = settings.get('_local_login_username', '')
    if owner and owner.casefold() != handle.casefold():
        raise ValueError('Saved account mismatch')
    auth = settings.get('authorization_data', {})
    cookies = settings.get('cookies', {})
    return {'owner': owner or handle, 'username': handle,
        'userId': str(auth.get('ds_user_id') or cookies.get('ds_user_id') or ''),
        'session': auth.get('sessionid') or cookies.get('sessionid') or '',
        'authorization': 'Bearer IGT:2:' + base64.b64encode(_json(auth)).decode() if auth else '',
        'mid': settings.get('mid') or '', 'claim': settings.get('ig_www_claim') or '0',
        'rur': settings.get('ig_u_rur') or '', 'csrf': cookies.get('csrftoken') or ''}


def restore_login_state(saved, settings, handle):
    """Restore one session's client, cookies and device together.

    A confirmed server session may be newer than an unfinished Dart checkpoint,
    especially after a mobile import. Never combine those two identities.
    """
    confirmed = legacy_snapshot(settings, handle)
    cached = saved.get('client') or {}
    for field in ('owner', 'username'):
        if cached.get(field) and cached[field].casefold() != handle.casefold():
            raise ValueError('Saved account mismatch')
    def complete(snapshot):
        return bool(re.fullmatch(r'[1-9][0-9]{0,29}', str(snapshot.get('userId', '')))
            and isinstance(snapshot.get('session'), str) and snapshot['session'])
    ids = {target: settings.get('uuids', {}).get(source)
        for target, source in [('uuid', 'uuid'), ('phone', 'phone_id'),
                               ('android', 'android_device_id')]}
    ids = {key: value for key, value in ids.items() if value}
    device = saved.setdefault('device', {})
    changed_identity = any(device.get(key) != value for key, value in ids.items())
    use_confirmed = complete(confirmed) and (settings.get('_mobile_handoff') == 1
        or not complete(cached))
    if use_confirmed:
        # The signing key belongs to the old identity if any device ID changed.
        if not ids or changed_identity:
            device.clear()
            device.update(ids)
        cookies = [{'name': name, 'value': value, 'domain': '.instagram.com',
            'path': '/', 'secure': True, 'httpOnly': name != 'csrftoken'}
            for name, value in {'sessionid': confirmed['session'],
                'ds_user_id': confirmed['userId'], 'mid': confirmed['mid'],
                'csrftoken': confirmed['csrf']}.items() if value]
        saved.update(client=confirmed, cookies=cookies)
        return confirmed, cookies, 'sessao_validada'
    snapshot = cached or confirmed
    if not device:
        device.update(ids)
    return snapshot, saved.get('cookies', []), 'checkpoint_dart' if cached else 'novo_login'


def run_app_login(payload, emit, read_input=None):
    executable = os.environ.get('RAMOS_DART_LOGIN')
    if not executable:
        raise RuntimeError('The app login engine is not installed')
    directory = Path(payload['directory'])
    directory.mkdir(parents=True, exist_ok=True)
    checkpoint_path = directory / 'dart-login.json'
    session_path = directory / 'session.json'
    saved = read_json(checkpoint_path) if checkpoint_path.exists() else {}
    settings = read_json(session_path) if session_path.exists() else {}
    handle = payload['username']
    snapshot, cookies, state_source = restore_login_state(saved, settings, handle)
    device = saved['device']
    identity = device_identity(device)
    write_json(checkpoint_path, saved)
    templates = json.loads((ROOT / 'dart_login/assets/login_payloads.json').read_text())
    initial = {'username': handle, 'password': payload.pop('password', ''),
        'verification_code': payload.pop('verification_code', ''),
        'authenticator_only': payload.get('two_factor_method') != 'auto',
        'proxy': bool(payload.get('proxy')), 'identity': identity, 'templates': templates,
        'client': snapshot, 'cookies': cookies}
    # Each login has its own process and connection pool. Its child dies on
    # worker termination too, so cancelling a login cannot leave it running.
    process = subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, encoding='utf-8', start_new_session=True)
    previous_signal = None
    def terminate(*_):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        raise SystemExit(0)
    try:
        import threading
        if threading.current_thread() is threading.main_thread():
            previous_signal = signal.signal(signal.SIGTERM, terminate)
        def send(value):
            process.stdin.write(json.dumps(value) + '\n')
            process.stdin.flush()
        send(initial)
        initial['password'] = ''
        initial['verification_code'] = ''
        completed = False
        for line in process.stdout:
            if len(line) > 8 * 1024 * 1024:
                raise ValueError('Oversized app event')
            event = json.loads(line)
            kind = event.get('type')
            if kind == 'encrypt':
                encrypted = encrypt_password(event.pop('password'), event['public_key'], event['key_id'])
                send({'ok': True, 'encrypted': encrypted})
            elif kind == 'registered':
                device['registered'] = True
                write_json(checkpoint_path, saved)
                send({'ok': True})
            elif kind == 'checkpoint':
                current = event['client']
                if (current.get('owner', '').casefold() != handle.casefold() or
                        current.get('username', '').casefold() != handle.casefold()):
                    raise ValueError('Returned account mismatch')
                saved.update(client=event['client'], cookies=event['cookies'])
                write_json(checkpoint_path, saved)
            elif kind == 'proxy_request':
                send(proxy_request(event, payload['proxy']))
            elif kind == 'input_required':
                emit('input_required', kind=event['kind'], message=event['message'])
                raw = read_input() if read_input else __import__('sys').stdin.readline()
                if not raw:
                    raise EOFError('Login cancelled')
                entry = json.loads(raw)
                # Input and challenge context stay inside this one process.
                send(entry)
                entry.clear()
            elif kind == 'log':
                emit('log', tone=event['tone'], message=event['message'])
            elif kind == 'diagnostic':
                write_json(directory / 'diagnostic.json', {**event['data'],
                    'adaptador_sessao': 'web-session-4', 'origem_estado': state_source})
            elif kind == 'authenticated':
                session = handoff_settings(event['handoff'], settings)
                write_json(session_path, session)
                saved.update(client=event['client'], cookies=event['cookies'])
                write_json(checkpoint_path, saved)
                emit('log', tone='success', message='Login confirmado. Sessão conectada.')
                emit('done', ok=True, authenticated=True)
                completed = True
            elif kind == 'done':
                emit('done', ok=False, authenticated=False)
                completed = True
        if not completed:
            raise RuntimeError('App engine ended without a result')
        process.wait(timeout=5)
    finally:
        if previous_signal is not None:
            signal.signal(signal.SIGTERM, previous_signal)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=3)
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
        process.stdin.close()
        process.stdout.close()


def proxy_request(event, proxy):
    import requests
    host, path = event['host'], event['path']
    if host not in {'i.instagram.com', 'b.i.instagram.com'} or not path.startswith(('/api/', '/graphql_www')):
        raise ValueError('Invalid app endpoint')
    with requests.Session() as session:
        session.trust_env = False
        session.proxies = {'http': proxy, 'https': proxy}
        response = session.request('POST' if event['body'] else 'GET',
            'https://' + host + path, data=event['body'] or None,
            headers=event['headers'], allow_redirects=False, timeout=45)
        return {'ok': True, 'status': response.status_code,
            'headers': dict(response.headers),
            'set_cookies': response.raw.headers.getlist('Set-Cookie'),
            'body': base64.b64encode(response.content).decode()}
