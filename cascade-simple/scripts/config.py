"""Pure configuration builders shared by production, Lima and offline tests."""
import copy
from urllib.parse import quote, urlencode

PRIVATE = [
    'geoip:private', '100.64.0.0/10', '192.0.2.0/24', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20', 'ff00::/8',
]
PUBLIC = ['0.0.0.0/0', '2000::/3']


def transport(path, domain=None):
    result = {'network': 'xhttp', 'xhttpSettings': {'path': path, 'mode': 'stream-up'}}
    if domain:
        result.update(security='tls', tlsSettings={'serverName': domain, 'alpn': ['h2'],
                                                  'fingerprint': 'firefox'})
        result['xhttpSettings']['host'] = domain
    return result


def outbound(address, domain, user_id, path, port=443):
    return {
        'tag': 'tunnel', 'protocol': 'vless',
        'settings': {'vnext': [{'address': address, 'port': port,
                               'users': [{'id': user_id, 'encryption': 'none'}]}]},
        'streamSettings': transport(path, domain),
    }


def server(role, settings, secrets):
    ru = role == 'ru'
    clients = ([{'id': user_id, 'email': name} for name, user_id in secrets['clients'].items()]
               if ru else [{'id': secrets['bridge_uuid'], 'email': 'ru-bridge'}])
    final = [{'action': 'block', 'ip': PRIVATE + ([] if ru else ['geoip:ru'])},
             {'action': 'allow', 'ip': ['geoip:ru'] if ru else PUBLIC}, {'action': 'block'}]
    rules = [{'type': 'field', 'ip': PRIVATE, 'outboundTag': 'deny'},
             {'type': 'field', 'ip': ['geoip:ru'], 'outboundTag': 'local' if ru else 'deny'},
             {'type': 'field', 'ip': PUBLIC, 'outboundTag': 'tunnel' if ru else 'local'},
             {'type': 'field', 'inboundTag': ['entry'], 'outboundTag': 'deny'}]
    result = {
        'log': {'loglevel': 'warning'}, 'dns': {'servers': ['localhost']},
        'inbounds': [{'tag': 'entry', 'listen': '/run/cascade-simple/xhttp.sock,0660',
                      'protocol': 'vless', 'settings': {'decryption': 'none', 'clients': clients},
                      'streamSettings': transport(secrets[role + '_path'])}],
        'outbounds': [{'tag': 'deny', 'protocol': 'blackhole'},
                      {'tag': 'local', 'protocol': 'freedom', 'settings': {'finalRules': final},
                       'streamSettings': {'sockopt': {'domainStrategy': 'ForceIP'}}}],
        'routing': {'domainStrategy': 'IPOnDemand', 'rules': rules},
    }
    if ru:
        result['outbounds'].append(outbound(settings['eu']['ip'], settings['eu']['domain'],
                                            secrets['bridge_uuid'], secrets['eu_path']))
        if settings.get('lab'):
            result['outbounds'][-1]['streamSettings']['tlsSettings']['useSystemCA'] = True
    return copy.deepcopy(result)


def client(settings, secrets, name, address=None, port=443):
    domain = settings['ru']['domain']
    result = {
        'log': {'loglevel': 'warning'},
        'inbounds': [{'tag': 'socks', 'listen': '127.0.0.1', 'port': 10808,
                      'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True}}],
        'outbounds': [outbound(address or domain, domain, secrets['clients'][name],
                               secrets['ru_path'], port)],
    }
    if settings.get('lab'):
        result['outbounds'][0]['streamSettings']['tlsSettings']['useSystemCA'] = True
    return result


def uri(settings, secrets, name):
    domain = settings['ru']['domain']
    query = urlencode({'encryption': 'none', 'security': 'tls', 'sni': domain, 'alpn': 'h2', 'fp': 'firefox',
                       'type': 'xhttp', 'host': domain, 'path': secrets['ru_path'],
                       'mode': 'stream-up'})
    return f"vless://{secrets['clients'][name]}@{domain}:443?{query}#{quote('Cascade-' + name)}"
