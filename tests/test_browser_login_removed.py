import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from app import RamosService, make_server


class RemovedBrowserLoginChecks(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.service = RamosService(self.directory.name, dependency_check=lambda: False)
        self.server = make_server(self.service, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.service.close()
        self.directory.cleanup()

    def test_old_form_routes_are_gone_without_starting_login_or_saving_credentials(self):
        sid = self.service.data['sessions'][0]['id']
        before = self.service.state_file.read_bytes()
        with patch.object(self.service, 'start', side_effect=AssertionError('login started')):
            for action in ['login', 'input']:
                connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
                try:
                    connection.request('POST', f'/api/sessions/{sid}/{action}',
                        json.dumps({'username': 'teste', 'password': 'synthetic-password', 'code': '123456'}),
                        {'Content-Type': 'application/json', 'X-Ramos-CSRF': self.service.csrf})
                    response = connection.getresponse()
                    self.assertEqual(response.status, 410)
                    self.assertNotIn('synthetic-password', response.read().decode())
                finally:
                    connection.close()
        self.assertEqual(self.service.state_file.read_bytes(), before)
        self.assertEqual(self.service.data['accounts'], [])
        self.assertEqual(self.service.jobs, {})

    def test_public_health_reports_the_browser_form_removed(self):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            connection.request('GET', '/api/health')
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertFalse(json.loads(response.read())['browser_login'])
        finally:
            connection.close()


if __name__ == '__main__':
    unittest.main()
