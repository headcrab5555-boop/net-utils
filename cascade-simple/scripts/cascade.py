#!/usr/bin/env python3
"""Prepare private state and run the two-node Ansible deployment."""
import argparse
import base64
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets as random
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
import uuid
import zipfile

from config import client, server, uri

ROOT = Path(__file__).resolve().parents[1]


def write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + '.tmp')
    with temporary.open('w') as stream:
        os.chmod(temporary, mode)
        stream.write(data if isinstance(data, str) else json.dumps(data, indent=2) + '\n')
    temporary.replace(path)


def checked(command, **kwargs):
    return subprocess.run([str(x) for x in command], check=True, **kwargs)


def validate(settings):
    for role in ('ru', 'eu'):
        node = settings[role]
        ipaddress.ip_address(node['ip'])
        if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', node['domain']):
            raise ValueError(f'Invalid DNS name for {role}')
        if not 1 <= node.get('ssh_port', 22) <= 65535 or node.get('ssh_port', 22) in (80, 443):
            raise ValueError('SSH port must be 1..65535, excluding 80 and 443')
    if settings['ru']['domain'] == settings['eu']['domain'] or settings['ru']['ip'] == settings['eu']['ip']:
        raise ValueError('Use distinct addresses and domains for the two nodes')
    names = settings['clients']
    if not names or len(set(names)) != len(names) or any(not re.fullmatch(r'[a-zA-Z0-9_-]{1,48}', n) for n in names):
        raise ValueError('Use unique client names containing letters, digits, _ or -')
    if not settings.get('lab', False) and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', settings['email']):
        raise ValueError('Supply a valid ACME email')


def prepare(state, settings):
    validate(settings)
    sites = {}
    for role in ('ru', 'eu'):
        directory = Path(settings[role].get('site_dir', ROOT / 'sites' / role)).resolve()
        if not (directory / 'index.html').is_file():
            raise ValueError(f'Site for {role} must contain index.html: {directory}')
        digest = hashlib.sha256()
        for path in sorted(directory.rglob('*')):
            if path.is_symlink():
                raise ValueError('Site symlinks are not supported: ' + str(path))
            if path.is_file():
                digest.update(str(path.relative_to(directory)).encode() + b'\0')
                digest.update(hashlib.sha256(path.read_bytes()).digest())
        sites[role] = {'site_directory': str(directory),
                       'site_root': '/var/www/cascade-simple/' + digest.hexdigest()[:20]}
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    state.chmod(0o700)
    secret_file = state / 'secrets.json'
    secret = json.loads(secret_file.read_text()) if secret_file.exists() else {
        'bridge_uuid': str(uuid.uuid4()), 'ru_path': '/' + random.token_hex(16) + '/',
        'eu_path': '/' + random.token_hex(16) + '/', 'clients': {},
    }
    secret['clients'] = {name: secret['clients'].get(name, str(uuid.uuid4())) for name in settings['clients']}
    write(secret_file, secret)
    key = state / 'id_ed25519'
    if not key.exists():
        checked(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'cascade-simple', '-f', key])
    known_hosts = state / 'known_hosts'
    if not known_hosts.exists():
        write(known_hosts, '')
    ssh_args = '-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=' + shlex.quote(str(known_hosts))
    common = {
        'ansible_user': 'cascade', 'ansible_ssh_private_key_file': str(key),
        'ansible_ssh_common_args': ssh_args, 'ansible_python_interpreter': '/usr/bin/python3',
        'admin_public_key': key.with_suffix('.pub').read_text().strip(),
        'admin_private_key': str(key), 'controller_state': str(state),
        'acme_email': settings['email'], 'cascade_lab': settings.get('lab', False),
        'artifacts_dir': str(ROOT / '.local/artifacts'),
        'artifact_lock': json.loads((ROOT / 'artifacts.lock.json').read_text()),
    }
    children = {}
    for role in ('ru', 'eu'):
        node = settings[role]
        host = {
            'ansible_host': node.get('ssh_host', node['ip']), 'ansible_port': node.get('ssh_port', 22),
            'node_role': role, 'node_domain': node['domain'], 'node_ip': node['ip'],
            'xhttp_path': secret[role + '_path'], 'xray_config': server(role, settings, secret),
        }
        host.update(sites[role])
        children[role] = {'hosts': {role: host}}
    inventory = {'all': {'vars': common, 'children': children}}
    write(state / 'settings.json', settings)
    write(state / 'inventory.json', inventory)
    destination = state / 'clients'
    destination.mkdir(exist_ok=True, mode=0o700)
    expected = set()
    for name in settings['clients']:
        link = uri(settings, secret, name) + '\n'
        for suffix, value in (('.txt', link), ('.json', client(settings, secret, name)),
                              ('.subscription.txt', base64.b64encode(link.encode()).decode() + '\n')):
            filename = name + suffix
            expected.add(filename)
            write(destination / filename, value)
    # This directory is exclusively generated; revoke old exports along with their UUIDs.
    for path in destination.iterdir():
        if path.is_file() and path.name not in expected:
            path.unlink()
    return inventory


def artifacts(architectures):
    lock = json.loads((ROOT / 'artifacts.lock.json').read_text())
    destination = ROOT / '.local/artifacts'
    destination.mkdir(parents=True, exist_ok=True)
    entries = [('geoip.dat', lock['geoip'])] + [(arch + '.zip', lock['xray'][arch]) for arch in architectures]
    for filename, spec in entries:
        path = destination / filename
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != spec['sha256']:
            partial = path.with_suffix('.download')
            checked(['curl', '--fail', '--location', '--retry', '3', '--connect-timeout', '20',
                     '--max-time', '300', '--output', partial, spec['url']])
            if hashlib.sha256(partial.read_bytes()).hexdigest() != spec['sha256']:
                partial.unlink()
                raise ValueError('Checksum mismatch: ' + filename)
            partial.replace(path)
        if filename.endswith('.zip'):
            binary_dir = destination / filename.removesuffix('.zip')
            binary_dir.mkdir(exist_ok=True)
            with zipfile.ZipFile(path) as archive:
                for member in ('xray', 'LICENSE'):
                    payload = archive.read(member)
                    target = binary_dir / member
                    if not target.exists() or target.read_bytes() != payload:
                        target.write_bytes(payload)
                (binary_dir / 'xray').chmod(0o755)
    print('Verified artifact cache:', destination)


def ansible(state, playbook, inventory=None, capture=False, extra_vars=None):
    binary = ROOT / '.venv/bin/ansible-playbook'
    env = dict(os.environ, ANSIBLE_CONFIG=str(ROOT / 'ansible.cfg'), ANSIBLE_HOME=str(ROOT / '.local/ansible'))
    extra = ['-e', json.dumps(extra_vars)] if extra_vars else []
    return checked([binary, '-i', inventory or state / 'inventory.json', ROOT / 'playbooks' / playbook, *extra],
                   cwd=ROOT, env=env, text=True, capture_output=capture)


def key_works(state, host):
    common = json.loads((state / 'inventory.json').read_text())['all']['vars']
    command = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-o', 'ControlPath=none',
               *shlex.split(common['ansible_ssh_common_args']), '-i', common['admin_private_key'],
               '-p', str(host['ansible_port']), 'cascade@' + host['ansible_host'], 'sudo -n true']
    return subprocess.run(command, capture_output=True).returncode == 0


def bootstrap(state, passwords=None):
    data = json.loads((state / 'inventory.json').read_text())
    for role in ('ru', 'eu'):
        host = data['all']['children'][role]['hosts'][role]
        if key_works(state, host):
            continue
        password = (passwords or {}).get(role) or os.environ.get('CASCADE_' + role.upper() + '_PASSWORD')
        if not password:
            password = getpass.getpass(role.upper() + ' root password: ')
        if not password:
            raise ValueError('Root password cannot be empty')
        host.update(ansible_user='root', ansible_password=password,
                    ansible_ssh_password_mechanism='ssh_askpass')
    # Root credentials exist only in this private, short-lived file and are never CLI arguments.
    with tempfile.TemporaryDirectory(prefix='bootstrap-', dir=state) as directory:
        path = Path(directory) / 'inventory.json'
        write(path, data)
        ansible(state, 'bootstrap.yml', path)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=ROOT / '.local/prod')
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init')
    for role in ('ru', 'eu'):
        init.add_argument('--' + role + '-ip', required=True)
        init.add_argument('--' + role + '-domain', required=True)
        init.add_argument('--' + role + '-ssh-port', type=int, default=22)
        init.add_argument('--' + role + '-site-dir', type=Path)
    init.add_argument('--acme-email', required=True)
    init.add_argument('--clients', nargs='+', default=['me'])
    fetch = sub.add_parser('fetch')
    fetch.add_argument('--arch', nargs='+', choices=['x86_64', 'aarch64'], default=['x86_64', 'aarch64'])
    for name in ('bootstrap', 'deploy', 'apply', 'verify'):
        sub.add_parser(name)
    export = sub.add_parser('clients')
    export.add_argument('--names', nargs='+', help='Replace the full client list; deploy afterwards to apply it')
    user = sub.add_parser('user', help='Add or revoke one user on the running RU node')
    user.add_argument('action', choices=['add', 'remove'])
    user.add_argument('name')
    backup = sub.add_parser('backup', help='Back up active users from both nodes and portable controller state')
    backup.add_argument('--output', type=Path)
    restore = sub.add_parser('restore', help='Restore a backup into a new state directory; does not deploy')
    restore.add_argument('--backup', type=Path, required=True)
    for role in ('ru', 'eu'):
        restore.add_argument('--' + role + '-ip')
        restore.add_argument('--' + role + '-domain')
        restore.add_argument('--' + role + '-ssh-port', type=int)
    args = parser.parse_args()
    state = args.state.resolve()
    if args.command == 'init':
        settings = {'email': args.acme_email, 'clients': args.clients}
        for role in ('ru', 'eu'):
            settings[role] = {field: getattr(args, role + '_' + field) for field in ('ip', 'domain', 'ssh_port')}
            if getattr(args, role + '_site_dir'):
                settings[role]['site_dir'] = str(getattr(args, role + '_site_dir').resolve())
        prepare(state, settings)
        print('Prepared:', state, '(root passwords will be requested by bootstrap/apply)')
    elif args.command == 'fetch':
        artifacts(args.arch)
    elif args.command == 'restore':
        from backup import restore_state
        overrides = {role: {field: getattr(args, role + '_' + field) for field in ('ip', 'domain', 'ssh_port')
                            if getattr(args, role + '_' + field) is not None} for role in ('ru', 'eu')}
        restore_state(args.backup.resolve(), state, overrides)
        print('Restored:', state, '; run apply with this --state after updating DNS.')
    elif args.command == 'backup':
        # Preserve the last deployment inventory: a backup must read live configuration,
        # not silently apply newer local users or site settings.
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + random.token_hex(3)
        destination = (args.output or ROOT / '.local/backups' / stamp).resolve()
        if destination.exists():
            raise ValueError('Backup destination must not exist')
        ansible(state, 'backup.yml', extra_vars={'backup_directory': str(destination)})
        print('Private backup:', destination)
    else:
        settings = json.loads((state / 'settings.json').read_text())
        if args.command == 'clients' and args.names:
            settings['clients'] = args.names
        if args.command == 'user':
            if args.action == 'add' and args.name not in settings['clients']:
                settings['clients'].append(args.name)
            elif args.action == 'remove':
                settings['clients'] = [name for name in settings['clients'] if name != args.name]
        prepare(state, settings)
        if args.command in ('bootstrap', 'apply'):
            bootstrap(state)
        if args.command in ('deploy', 'apply'):
            artifacts(['x86_64', 'aarch64'])
            ansible(state, 'site.yml')
        if args.command in ('verify', 'deploy', 'apply'):
            ansible(state, 'verify.yml')
        if args.command == 'user':
            ansible(state, 'users.yml')
            print('User list applied to RU; existing names kept their UUIDs.')
            if args.action == 'add':
                print('Import link:', state / 'clients' / (args.name + '.txt'))
        if args.command in ('clients', 'deploy', 'apply'):
            print('Private client exports:', state / 'clients')
        if args.command == 'clients' and args.names:
            print('Run deploy to apply the updated client list to the nodes.')


if __name__ == '__main__':
    main()
