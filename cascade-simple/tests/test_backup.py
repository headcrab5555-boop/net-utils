import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from backup import live_secrets, restore_state, seal, verify_backup
from cascade import prepare, write
from config import server


class BackupTests(unittest.TestCase):
    def test_move_ips_without_changing_client_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            state, backup, restored = base / 'original', base / 'backup', base / 'restored'
            settings = {'ru': {'ip': '192.0.2.1', 'domain': 'ru.example.org'},
                        'eu': {'ip': '192.0.2.2', 'domain': 'eu.example.org'},
                        'email': 'admin@example.org', 'clients': ['me', 'friend']}
            prepare(state, settings)
            secret = json.loads((state / 'secrets.json').read_text())
            for role in ('ru', 'eu'):
                write(backup / 'runtime' / (role + '.json'), server(role, settings, secret))
            seal(state, backup)
            restore_state(backup, restored, {'ru': {'ip': '203.0.113.1'}, 'eu': {'ip': '203.0.113.2'}})
            for name in settings['clients']:
                self.assertEqual((state / 'clients' / (name + '.txt')).read_bytes(),
                                 (restored / 'clients' / (name + '.txt')).read_bytes())
            self.assertEqual(secret, json.loads((restored / 'secrets.json').read_text()))
            self.assertEqual(json.loads((restored / 'settings.json').read_text())['ru']['ip'], '203.0.113.1')
            with self.assertRaises(ValueError):
                restore_state(backup, restored, {})
            (backup / 'state/secrets.json').write_text('{}')
            with self.assertRaises(ValueError):
                verify_backup(backup)

    def test_live_users_are_authoritative_and_bridge_must_agree(self):
        settings = {'eu': {'ip': '192.0.2.2', 'domain': 'eu.example.org'}}
        secret = {'clients': {'actual-user': '11111111-1111-4111-8111-111111111111'},
                  'bridge_uuid': '22222222-2222-4222-8222-222222222222', 'ru_path': '/ru-path/', 'eu_path': '/eu-path/'}
        ru, eu = server('ru', settings, secret), server('eu', settings, secret)
        self.assertEqual(live_secrets(ru, eu), secret)
        eu['inbounds'][0]['settings']['clients'][0]['id'] = '33333333-3333-4333-8333-333333333333'
        with self.assertRaises(ValueError):
            live_secrets(ru, eu)


if __name__ == '__main__':
    unittest.main()
