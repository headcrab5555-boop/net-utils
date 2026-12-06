#!/usr/bin/env python3
"""Disposable two-VM integration lab; no host mounts or VM autostart."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys
import time

from cascade import ROOT, ansible, artifacts, bootstrap, checked, prepare, write
from config import client

STATE = ROOT / '.local/lab'
# Lima Unix socket paths have a small length limit. A project-specific /tmp directory
# avoids that limit while keeping other projects' VM state completely separate.
LIMA_HOME = Path('/private/tmp/cascade-simple-lima-' + hashlib.sha256(str(ROOT).encode()).hexdigest()[:10])
ENV = dict(os.environ, LIMA_HOME=str(LIMA_HOME))
NAMES = {'ru': 'cascade-simple-ru', 'eu': 'cascade-simple-eu'}


def lima(*arguments, capture=False, check=True):
    return subprocess.run(['limactl', '--tty=false', *map(str, arguments)], env=ENV, cwd=ROOT,
                          check=check, capture_output=capture, text=True)


def shell(role, *arguments, capture=False, check=True):
    return lima('shell', '--workdir=/', NAMES[role], *arguments, capture=capture, check=check)


def instances():
    return {entry['name']: entry for entry in map(json.loads, lima('list', '--json', capture=True).stdout.splitlines())}


def tls():
    directory = STATE / 'tls'
    directory.mkdir(exist_ok=True, mode=0o700)
    ca_config = directory / 'ca.conf'
    write(ca_config, '[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n'
                     '[dn]\nCN=Cascade Simple Lima CA\n[ca]\nbasicConstraints=critical,CA:TRUE\n'
                     'keyUsage=critical,keyCertSign,cRLSign\n')
    if not (directory / 'ca.crt').exists():
        checked(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
                 '-config', ca_config, '-keyout', directory / 'ca.key', '-out', directory / 'ca.crt'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for role in NAMES:
        if (directory / (role + '.crt')).exists():
            continue
        write(directory / (role + '.ext'), f'subjectAltName=DNS:{role}.cascade.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
        checked(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + role + '.cascade.test',
                 '-keyout', directory / (role + '.key'), '-out', directory / (role + '.csr')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        checked(['openssl', 'x509', '-req', '-in', directory / (role + '.csr'), '-CA', directory / 'ca.crt',
                 '-CAkey', directory / 'ca.key', '-CAcreateserial', '-days', '30',
                 '-extfile', directory / (role + '.ext'), '-out', directory / (role + '.crt')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def up():
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    LIMA_HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    current = instances()
    passwords_path = STATE / 'bootstrap-passwords.json'
    passwords = json.loads(passwords_path.read_text()) if passwords_path.exists() else {}
    settings = {'email': 'lab@example.invalid', 'clients': ['me', 'friend'], 'lab': True}
    known_hosts = []
    for index, (role, name) in enumerate(NAMES.items()):
        config = {
            'vmType': 'vz', 'arch': 'aarch64', 'images': [json.loads((ROOT / 'lab/image.json').read_text())],
            'cpus': 2, 'memory': '1GiB', 'disk': '8GiB', 'mounts': [],
            'containerd': {'system': False, 'user': False},
            'user': {'name': 'lima-admin', 'uid': 1000, 'home': '/home/lima-admin', 'shell': '/bin/bash'},
            'ssh': {'loadDotSSHPubKeys': False, 'forwardAgent': False, 'overVsock': False, 'localPort': 22351 + index},
            'networks': [{'lima': 'user-v2'}],
            'portForwards': [{'guestIP': '0.0.0.0', 'guestIPMustBeZero': False, 'proto': 'any',
                              'guestPortRange': [1, 65535], 'ignore': True}],
        }
        path = STATE / (role + '.yaml')
        write(path, config)
        if name not in current:
            lima('create', '--name=' + name, path)
        lima('start', name)
        needs_password = role not in passwords and shell(
            role, 'test', '!', '-f', '/etc/ssh/sshd_config.d/00-cascade-simple.conf', capture=True, check=False
        ).returncode == 0
        if name not in current or needs_password:
            password = secrets.token_urlsafe(30)
            # Password is piped over Lima's existing key connection, never passed in argv.
            program = (
                "import pathlib,subprocess,sys\n"
                "subprocess.run(['chpasswd'],input='root:'+sys.stdin.read().strip()+'\\n',text=True,check=True)\n"
                "pathlib.Path('/etc/ssh/sshd_config.d/00-lab-root.conf').write_text('PermitRootLogin yes\\nPasswordAuthentication yes\\n')\n"
                "subprocess.run(['systemctl','reload','ssh'],check=True)\n"
            )
            subprocess.run(['limactl', '--tty=false', 'shell', '--workdir=/', name, 'sudo', 'python3', '-c', program],
                           input=password, env=ENV, check=True, text=True)
            passwords[role] = password
            write(passwords_path, passwords)
        values = {}
        for line in lima('show-ssh', '--format=config', name, capture=True).stdout.splitlines():
            parts = shlex.split(line)
            if len(parts) == 2:
                values[parts[0].lower()] = parts[1]
        port = int(values['port'])
        for line in (LIMA_HOME / name / 'ssh.known_hosts').read_text().splitlines():
            fields = line.split()
            if fields and not line.startswith('#'):
                if len(fields) != 3 or 'lima-' + name not in fields[0].split(','):
                    raise ValueError('Unexpected Lima pinned SSH host key')
                known_hosts.append(f'[127.0.0.1]:{port} ' + ' '.join(fields[1:]))
        addresses = json.loads(shell(role, 'ip', '-j', '-4', 'addr', 'show', 'scope', 'global', capture=True).stdout)
        candidates = [a['local'] for interface in addresses for a in interface.get('addr_info', [])
                      if a.get('local') and ipaddress.ip_address(a['local']) in ipaddress.ip_network('192.168.104.0/24')]
        if len(candidates) != 1:
            raise RuntimeError('Expected exactly one Lima user-v2 IP')
        settings[role] = {'ip': candidates[0], 'domain': role + '.cascade.test',
                          'ssh_host': '127.0.0.1', 'ssh_port': port}
    prepare(STATE, settings)
    write(STATE / 'known_hosts', '\n'.join(known_hosts) + '\n')
    tls()
    return passwords


def destroy():
    existing = instances()
    for name in NAMES.values():
        if name in existing:
            lima('delete', '--force', name)
    if set(instances()).intersection(NAMES.values()):
        raise RuntimeError('Lima cleanup did not finish')
    password_file = STATE / 'bootstrap-passwords.json'
    password_file.unlink(missing_ok=True)


def fixtures(name='me', credentials_state=STATE):
    settings = json.loads((credentials_state / 'settings.json').read_text())
    secret = json.loads((credentials_state / 'secrets.json').read_text())
    write(STATE / 'probe-client.json', client(settings, secret, name, address='127.0.0.1'))
    ansible(STATE, 'lab-fixtures.yml')


def probe(target, expected=None, blocked=False):
    result = shell('ru', 'curl', '--silent', '--show-error', '--fail', '--max-time', '8',
                   '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:10808',
                   'http://' + target + ':18081/', capture=True, check=False)
    if blocked:
        if result.returncode == 0:
            raise AssertionError('Expected blocked request: ' + target)
    elif result.returncode != 0 or result.stdout.strip() != expected:
        raise AssertionError(f'Unexpected exit for {target}: rc={result.returncode}, response={result.stdout!r}, {result.stderr}')


def connectivity():
    for target, role in [('5.255.255.5', 'ru'), ('1.1.1.2', 'eu'),
                          ('ru-probe.cascade.test', 'ru'), ('eu-probe.cascade.test', 'eu')]:
        probe(target, role)
    probe('127.0.0.1', blocked=True)
    probe('private-probe.cascade.test', blocked=True)
    # Real SOCKS UDP association -> VLESS -> both HTTP/2 TLS hops -> UDP fixture.
    shell('ru', 'sudo', 'python3', '/opt/cascade-simple/lab-probe.py')


def user_lifecycle(report):
    from backup import restore_state
    original = json.loads((STATE / 'secrets.json').read_text())
    command = [sys.executable, ROOT / 'scripts/cascade.py', '--state', STATE]
    unaffected = [('eu', 'cascade-simple-xray'), ('eu', 'nginx'), ('ru', 'nginx')]
    pids = {(role, unit): shell(role, 'systemctl', 'show', '--property=MainPID', '--value', unit, capture=True).stdout
            for role, unit in unaffected}
    report['stage'] = 'add-and-revoke-user'
    checked([*command, 'user', 'add', 'lab-newcomer'])
    after = json.loads((STATE / 'secrets.json').read_text())
    if any(after['clients'].get(name) != user_id for name, user_id in original['clients'].items()):
        raise AssertionError('Adding a user changed existing UUIDs')
    result = checked([*command, 'user', 'add', 'lab-newcomer'], capture_output=True, text=True)
    import re
    if re.findall(r'changed=(\d+)', result.stdout) != ['0']:
        raise AssertionError('Repeated user add must be idempotent')
    fixtures('lab-newcomer')
    probe('1.1.1.2', 'eu')
    checked([*command, 'user', 'remove', 'lab-newcomer'])
    probe('1.1.1.2', blocked=True)
    for role, unit in unaffected:
        if shell(role, 'systemctl', 'show', '--property=MainPID', '--value', unit, capture=True).stdout != pids[role, unit]:
            raise AssertionError('User management restarted unrelated service ' + unit)
    report['stage'] = 'backup-and-restore-users'
    stamp = str(time.time_ns())
    destination = STATE / 'backups' / stamp
    restored = STATE / 'restored' / stamp
    checked([*command, 'backup', '--output', destination])
    restore_state(destination, restored, {})
    # Production reissues ACME certificates. Only the test environment needs the
    # existing private CA fixtures, which deliberately are not part of a backup.
    shutil.copytree(STATE / 'tls', restored / 'tls')
    for name in original['clients']:
        if (STATE / 'clients' / (name + '.txt')).read_bytes() != (restored / 'clients' / (name + '.txt')).read_bytes():
            raise AssertionError('Restore changed an imported client link')
    # Keep an old friend profile in the test client, revoke it, then restore it from
    # the snapshot. Success must not depend on re-importing a newly issued UUID.
    fixtures('friend', restored)
    checked([*command, 'user', 'remove', 'friend'])
    probe('1.1.1.2', blocked=True)
    ansible(restored, 'site.yml')
    probe('1.1.1.2', 'eu')
    write(STATE / 'secrets.json', json.loads((restored / 'secrets.json').read_text()))
    prepare(STATE, json.loads((destination / 'state/settings.json').read_text()))
    fixtures()
    print('User add/revoke, unchanged EU/nginx PIDs, and old-profile backup recovery passed', flush=True)


def integration(report):
    report['stage'] = 'create-vms'
    passwords = up()
    report['stage'] = 'root-password-bootstrap'
    bootstrap(STATE, passwords)
    (STATE / 'bootstrap-passwords.json').unlink(missing_ok=True)
    report['stage'] = 'deploy'
    artifacts(['aarch64'])
    ansible(STATE, 'site.yml')
    ansible(STATE, 'verify.yml')
    report['stage'] = 'idempotence'
    for playbook in ('bootstrap.yml', 'site.yml'):
        result = ansible(STATE, playbook, capture=True)
        write(STATE / (playbook + '.repeat.log'), result.stdout)
        import re
        recaps = re.findall(r'changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)', result.stdout)
        if len(recaps) != 2 or any(any(int(v) for v in row) for row in recaps):
            raise AssertionError('Idempotence failed: ' + playbook + '; see .local/lab repeat log')
    fixtures()
    report['stage'] = 'tcp-dns-udp-upload'
    connectivity()
    user_lifecycle(report)
    report['stage'] = 'eu-failure'
    shell('eu', 'sudo', 'systemctl', 'stop', 'cascade-simple-xray')
    try:
        probe('5.255.255.5', 'ru')
        probe('1.1.1.2', blocked=True)
        probe('127.0.0.1', blocked=True)
    finally:
        shell('eu', 'sudo', 'systemctl', 'start', 'cascade-simple-xray')
    connectivity()
    report['stage'] = 'certificate-renewal-hook'
    for role in NAMES:
        shell(role, 'sudo', '/etc/letsencrypt/renewal-hooks/deploy/cascade-simple-nginx')
    connectivity()
    report['stage'] = 'reboot'
    ansible(STATE, 'lab-reboot.yml')
    ansible(STATE, 'verify.yml')
    connectivity()
    # Outgoing UDP sockets may appear as UNCONN in ss; health checks must still
    # pass with recent UDP traffic and enforce Unix-only *VPN inbounds*.
    ansible(STATE, 'verify.yml')
    report.update(stage='complete', passed=True,
                  checks=['password bootstrap', 'key-only SSH', 'idempotent bootstrap/deploy',
                          'TLS/XHTTP through both nginx Unix sockets', 'GeoIP RU/EU by IP and domain',
                          'private IP/domain blocked', 'UDP RU/EU', 'large streaming upload',
                          'invalid TLS name and unknown UUID rejected', 'distinct RU/EU sites',
                          'Unix-only VPN inbound; no server TCP listener',
                          'health checks after UDP traffic',
                          'idempotent user add and revocation without restarting EU/nginx',
                          'live backup and old-profile recovery after revocation',
                          'EU failure without direct fallback', 'renewal hook', 'reboot recovery'])


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['up', 'test', 'verify', 'destroy'])
    parser.add_argument('--keep', action='store_true', help='Keep this lab for debugging after test')
    args = parser.parse_args()
    if args.action == 'up':
        up()
    elif args.action == 'verify':
        connectivity()
        ansible(STATE, 'verify.yml')
        report_path = STATE / 'report.json'
        if report_path.exists():
            report = json.loads(report_path.read_text())
            report['checks'] = [item for item in report.get('checks', []) if item != 'server Xray has no TCP/UDP listeners']
            for item in ('Unix-only VPN inbound; no server TCP listener', 'health checks after UDP traffic'):
                if item not in report['checks']:
                    report['checks'].append(item)
            report['post_verified_at'] = time.time()
            write(report_path, report)
    elif args.action == 'destroy':
        destroy()
        if (STATE / 'report.json').exists():
            report = json.loads((STATE / 'report.json').read_text())
            report.update(cleanup=True, cleaned_at=time.time())
            write(STATE / 'report.json', report)
    else:
        report = {'started_at': time.time(), 'passed': False, 'cleanup': False}
        try:
            integration(report)
        except Exception as error:
            report['error'] = str(error)
            raise
        finally:
            try:
                if not args.keep:
                    destroy()
                    report['cleanup'] = True
            finally:
                report['finished_at'] = time.time()
                write(STATE / 'report.json', report)
                print('Report:', STATE / 'report.json', flush=True)


if __name__ == '__main__':
    main()
