import json
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from cascade import prepare, validate
from config import client, server, uri


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.settings = {'ru': {'ip': '192.0.2.1', 'domain': 'ru.example.org'},
                         'eu': {'ip': '192.0.2.2', 'domain': 'eu.example.org'},
                         'email': 'admin@example.org', 'clients': ['me', 'friend']}

    def test_persistent_credentials_and_revocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            prepare(state, self.settings)
            original = json.loads((state / 'secrets.json').read_text())
            prepare(state, self.settings)
            self.assertEqual(original, json.loads((state / 'secrets.json').read_text()))
            self.settings['clients'] = ['me', 'new-friend']
            inventory = prepare(state, self.settings)
            new = json.loads((state / 'secrets.json').read_text())
            self.assertEqual(original['clients']['me'], new['clients']['me'])
            self.assertEqual(original['bridge_uuid'], new['bridge_uuid'])
            self.assertNotIn('friend', new['clients'])
            self.assertFalse((state / 'clients/friend.txt').exists())
            ru_config = inventory['all']['children']['ru']['hosts']['ru']['xray_config']
            uuids = [c['id'] for c in ru_config['inbounds'][0]['settings']['clients']]
            self.assertNotIn(original['clients']['friend'], uuids)
            self.assertEqual((state / 'secrets.json').stat().st_mode & 0o777, 0o600)
            link = urlsplit(uri(self.settings, new, 'me'))
            query = parse_qs(link.query)
            self.assertEqual(query['path'], [new['ru_path']])
            self.assertEqual(query['mode'], ['stream-up'])
            self.assertEqual(query['alpn'], ['h2'])
            self.assertEqual(query['fp'], ['firefox'])
            self.assertEqual(link.username, new['clients']['me'])
            self.assertNotIn(new['bridge_uuid'], (state / 'clients/me.json').read_text())
            self.assertNotIn('ansible_password', (state / 'inventory.json').read_text())

    def test_reject_unsafe_inputs_before_writing(self):
        for field, value in [('domain', 'x; injected'), ('domain', '../etc'), ('ip', 'not-an-ip'), ('ssh_port', 443)]:
            with self.subTest(field=field, value=value):
                settings = json.loads(json.dumps(self.settings))
                settings['ru'][field] = value
                with self.assertRaises(ValueError):
                    validate(settings)
        self.settings['clients'] = ['../secret']
        with self.assertRaises(ValueError):
            validate(self.settings)

    def test_unknown_country_and_eu_failure_cannot_select_ru_direct(self):
        secret = {'clients': {'me': 'test-client'}, 'bridge_uuid': 'bridge', 'ru_path': '/ru/', 'eu_path': '/eu/'}
        config = server('ru', self.settings, secret)
        rules = config['routing']['rules']
        # All public IPs (not just known foreign country lists) take the EU tunnel.
        self.assertEqual(rules[2]['ip'], ['0.0.0.0/0', '2000::/3'])
        self.assertEqual(rules[2]['outboundTag'], 'tunnel')
        self.assertEqual(config['outbounds'][0]['protocol'], 'blackhole')
        direct = next(o for o in config['outbounds'] if o['tag'] == 'local')
        self.assertEqual(direct['settings']['finalRules'][-1], {'action': 'block'})
        self.assertEqual(direct['settings']['finalRules'][1]['ip'], ['geoip:ru'])
        for output in (client(self.settings, secret, 'me')['outbounds'][0], config['outbounds'][-1]):
            self.assertEqual(output['streamSettings']['security'], 'tls')
            self.assertEqual(output['streamSettings']['tlsSettings']['fingerprint'], 'firefox')
            self.assertNotIn('allowInsecure', output['streamSettings']['tlsSettings'])


if __name__ == '__main__':
    unittest.main()
