import base64
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from dart_app_login import device_identity, encrypt_password, run_app_login
from storage import read_json, write_json
import worker


def decode_url(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


class AppCryptoTests(unittest.TestCase):
    def test_native_identity_signatures_and_stable_device(self):
        state = {}
        identity = device_identity(state)
        token = json.loads(decode_url(identity['registration']))
        signature = token['signatures'][0]
        payload = json.loads(decode_url(token['payload']))
        protected = json.loads(decode_url(signature['protected']))
        key = serialization.load_der_public_key(base64.b64decode(payload['pub']))
        key.verify(decode_url(signature['signature']),
            (signature['protected'] + '.' + token['payload']).encode(), ec.ECDSA(hashes.SHA256()))
        parts = identity['usdidHeader'].split('.')
        key.verify(decode_url(parts[2]), '.'.join(parts[:2]).encode(), ec.ECDSA(hashes.SHA256()))
        self.assertEqual(protected['alg'], 'ES256')
        self.assertEqual(payload['aud'], '567067343352427')
        state['registered'] = True
        again = device_identity(state)
        self.assertEqual(again['uuid'], identity['uuid'])
        self.assertEqual(again['registered'], 'true')

    def test_android_envelope_decrypts_utf8_and_uses_fresh_keys(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        password = 'synthetic-sênha-🔒'
        result = encrypt_password(password, public, '7')
        prefix, version, timestamp, encoded = result.split(':')
        self.assertEqual((prefix, version), ('#PWD_INSTAGRAM', '4'))
        data = base64.b64decode(encoded)
        self.assertEqual(data[:2], bytes([1, 7]))
        size, = struct.unpack('<H', data[14:16])
        secret = key.decrypt(data[16:16+size], padding.PKCS1v15())
        tag, cipher = data[16+size:32+size], data[32+size:]
        clear = AESGCM(secret).decrypt(data[2:14], cipher+tag, timestamp.encode())
        self.assertEqual(clear.decode(), password)
        self.assertNotEqual(encrypt_password(password, public, '7'), result)


BINARY = os.environ.get('RAMOS_TEST_APP_LOGIN')


@unittest.skipUnless(BINARY, 'Compile fixture_login.dart and set RAMOS_TEST_APP_LOGIN')
class AppWorkerTests(unittest.TestCase):
    def run_login(self, name, entry=None, extra=None):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        events = []
        payload = {'mode': 'login', 'username': name, 'password': 'synthetic-password',
            'directory': temp.name, 'two_factor_method': 'autenticador', **(extra or {})}
        with patch.dict(os.environ, {'RAMOS_DART_LOGIN': BINARY}):
            run_app_login(payload, lambda event_type, **values: events.append({'type': event_type, **values}),
                read_input=lambda: json.dumps(entry or {'code': '123456'}))
        for path in Path(temp.name).glob('*.json'):
            content = path.read_text()
            self.assertNotIn('synthetic-password', content)
            self.assertNotIn('JBSWY3DPEHPK3PXP', content)
        return events, Path(temp.name)

    def test_browser_code_continues_exact_dart_context_and_saves_action_session(self):
        events, directory = self.run_login('fixture_user')
        self.assertTrue(events[-1]['authenticated'])
        self.assertEqual([x['kind'] for x in events if x['type'] == 'input_required'], ['authenticator'])
        settings = read_json(directory / 'session.json')
        self.assertEqual(settings['_local_login_username'], 'fixture_user')
        self.assertEqual(settings['authorization_data']['ds_user_id'], '123')
        self.assertEqual(read_json(directory / 'diagnostic.json')['estado'], 'success')

    def test_grouped_base32_is_generated_by_dart_without_persistence(self):
        events, _ = self.run_login('secret_user', {'secret': 'JBSW Y3DP EHPK 3PXP'})
        self.assertTrue(events[-1]['authenticated'])

    def test_large_homepage_still_reaches_browser_two_factor(self):
        events, directory = self.run_login('large_home')
        self.assertTrue(events[-1]['authenticated'])
        report = read_json(directory / 'diagnostic.json')['preparacao']
        self.assertEqual(report['origem_aac'], 'tabela_bloks')
        self.assertTrue(report['aac_presente'])

    def test_launcher_401_with_public_key_continues_to_browser_two_factor(self):
        events, directory = self.run_login('launcher_key_401')
        self.assertTrue(events[-1]['authenticated'])
        self.assertEqual([x['kind'] for x in events if x['type'] == 'input_required'], ['authenticator'])
        report = read_json(directory / 'diagnostic.json')
        self.assertTrue(report['chave_senha']['chave_recebida_com_http_401'])
        self.assertTrue(report['chave_senha']['cabecalhos_completos'])
        self.assertEqual(sum(x['rota'] == '/api/v1/launcher/sync/' for x in report['etapas']), 1)

    def test_launcher_401_without_key_stops_and_preserves_refusal_category(self):
        events, directory = self.run_login('launcher_no_key_401')
        self.assertFalse(events[-1]['authenticated'])
        self.assertFalse(any(x['type'] == 'input_required' for x in events))
        report = read_json(directory / 'diagnostic.json')
        self.assertFalse(report['chave_senha']['cabecalhos_completos'])
        self.assertEqual(report['chave_senha']['mensagem_provedor'], 'aguardar_alguns_minutos')
        self.assertEqual(len(report['etapas']), 5)
        self.assertFalse((directory / 'session.json').exists())

    def test_original_python_password_key_lookup_accepts_401_headers_once(self):
        from instagrapi import Client
        from instagrapi.exceptions import ClientError
        from requests import Response
        client = Client()
        try:
            response = Response()
            response.status_code = 401
            response._content = b'{"status":"fail","message":"login_required"}'
            response.headers.update({'ig-set-password-encryption-pub-key': 'key',
                'ig-set-password-encryption-key-id': '1'})
            client.last_response = response
            with patch.object(client, '_send_private_request', side_effect=ClientError('unauthorized')) as request:
                self.assertEqual(client.password_publickeys(), (1, 'key'))
                request.assert_called_once()
                self.assertEqual(request.call_args.args[0], 'launcher/sync/')
        finally:
            client.private.close()
            client.public.close()

    def test_missing_preparation_is_identified_and_never_requests_a_code(self):
        for name, error in [('missing_aac', 'caa_aac_ausente'),
                            ('missing_nonce', 'attestation_nonce_ausente')]:
            with self.subTest(name=name):
                events, directory = self.run_login(name)
                self.assertFalse(events[-1]['authenticated'])
                self.assertFalse(any(x['type'] == 'input_required' for x in events))
                report = read_json(directory / 'diagnostic.json')
                self.assertEqual(report['erro'], error)
                self.assertEqual(len(report['etapas']), 3)
                self.assertFalse((directory / 'session.json').exists())

    def test_http_429_and_unknown_context_stop_without_success_or_session(self):
        for name in ['limit_user', 'no_context']:
            with self.subTest(name=name):
                events, directory = self.run_login(name)
                self.assertFalse(events[-1]['authenticated'])
                self.assertFalse((directory / 'session.json').exists())
                self.assertFalse(any(x['type'] == 'input_required' for x in events))

    def test_worker_selects_app_engine_and_does_not_start_legacy_login(self):
        with patch.dict(os.environ, {'RAMOS_DART_LOGIN': BINARY}), \
                patch('dart_app_login.run_app_login') as run, \
                patch('instagram_login_apk.load_client_class', side_effect=AssertionError('legacy login')):
            worker.run({'mode': 'login'})
            run.assert_called_once()

    def test_saved_browser_session_validates_without_password(self):
        with tempfile.TemporaryDirectory() as directory:
            device = {}
            device_identity(device)
            snapshot = {'owner': 'saved_user', 'username': 'saved_user',
                'userId': '123', 'session': 'synthetic-session', 'authorization': '',
                'mid': '', 'claim': '0', 'rur': '', 'csrf': ''}
            write_json(Path(directory) / 'dart-login.json',
                {'device': device, 'client': snapshot, 'cookies': []})
            events = []
            with patch.dict(os.environ, {'RAMOS_DART_LOGIN': BINARY}):
                run_app_login({'mode': 'login', 'username': 'saved_user', 'password': '',
                    'directory': directory},
                    lambda event_type, **values: events.append({'type': event_type, **values}))
            self.assertTrue(events[-1]['authenticated'])
            self.assertFalse(any(x['type'] == 'input_required' for x in events))
            steps = read_json(Path(directory) / 'diagnostic.json')['etapas']
            self.assertEqual(len(steps), 1)
            self.assertEqual(steps[0]['rota'], '/api/v1/accounts/current_user/?edit=true')


if __name__ == '__main__':
    unittest.main()
