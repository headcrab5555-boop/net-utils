"""Exercise UDP through SOCKS and streaming XHTTP uploads inside the RU guest."""
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import uuid


def read_exact(sock, size):
    result = b''
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise AssertionError('Unexpected SOCKS EOF')
        result += chunk
    return result


for target, role in [('5.255.255.5', 'ru'), ('1.1.1.2', 'eu')]:
    with socket.create_connection(('127.0.0.1', 10808), timeout=10) as control:
        control.sendall(b'\x05\x01\x00')
        assert read_exact(control, 2) == b'\x05\x00'
        control.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
        head = read_exact(control, 4)
        assert head == b'\x05\x00\x00\x01', head
        relay = socket.inet_ntoa(read_exact(control, 4))
        port = struct.unpack('!H', read_exact(control, 2))[0]
        if relay == '0.0.0.0':
            relay = '127.0.0.1'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(10)
            packet = b'\x00\x00\x00\x01' + socket.inet_aton(target) + struct.pack('!H', 18081) + b'cascade-udp'
            udp.sendto(packet, (relay, port))
            result = udp.recv(4096)
            assert result[10:] == role.encode() + b':cascade-udp', result
    body = os.urandom(2 * 1024 * 1024)
    result = subprocess.run(['curl', '--fail', '--silent', '--show-error', '--max-time', '30', '--noproxy', '',
                             '--proxy', 'socks5h://127.0.0.1:10808', '--data-binary', '@-',
                             f'http://{target}:18081/'], input=body, capture_output=True, check=True)
    assert result.stdout.decode() == role + ':' + hashlib.sha256(body).hexdigest()
print('UDP and 2 MiB upload passed through RU and EU exits')

# Explicitly verify that the TLS trust and VLESS authentication checks are active.
original = json.loads(Path('/etc/cascade-simple/probe-client.json').read_text())
binary = sorted(Path('/opt/cascade-simple').glob('xray-*/xray'))[-1]
for failure in ('tls-name', 'uuid'):
    config = json.loads(json.dumps(original))
    config['inbounds'][0]['port'] = 10809
    if failure == 'tls-name':
        config['outbounds'][0]['streamSettings']['tlsSettings']['serverName'] = 'wrong.cascade.test'
    else:
        config['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'] = str(uuid.uuid4())
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'client.json'
        path.write_text(json.dumps(config))
        process = subprocess.Popen([binary, 'run', '-config', path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for attempt in range(50):
                try:
                    with socket.create_connection(('127.0.0.1', 10809), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError('Negative-test client failed to start')
            result = subprocess.run(['curl', '--fail', '--silent', '--max-time', '5', '--noproxy', '',
                                     '--proxy', 'socks5h://127.0.0.1:10809', 'http://5.255.255.5:18081/'],
                                    capture_output=True)
            assert result.returncode != 0, 'Connection accepted with invalid ' + failure
        finally:
            process.terminate()
            process.wait(timeout=5)
print('Wrong TLS server name and unknown VLESS UUID rejected')
