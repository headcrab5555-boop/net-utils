"""Portable backups; live Xray configs are authoritative for UUIDs and paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import uuid

from cascade import ROOT, prepare, validate, write


def live_secrets(ru, eu):
    for config in (ru, eu):
        if len(config['inbounds']) != 1 or config['inbounds'][0]['tag'] != 'entry':
            raise ValueError('Expected the managed single-entry Xray configuration')
    inbound = ru['inbounds'][0]
    clients = {}
    for user in inbound['settings']['clients']:
        name = user['email']
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,48}', name) or name in clients:
            raise ValueError('User names must be unique and portable')
        clients[name] = str(uuid.UUID(user['id']))
    bridge = next(item for item in ru['outbounds'] if item['tag'] == 'tunnel')
    bridge_id = str(uuid.UUID(bridge['settings']['vnext'][0]['users'][0]['id']))
    peers = eu['inbounds'][0]['settings']['clients']
    if len(peers) != 1 or str(uuid.UUID(peers[0]['id'])) != bridge_id:
        raise ValueError('RU and EU disagree about the bridge UUID; backup is incomplete')
    paths = {role + '_path': config['inbounds'][0]['streamSettings']['xhttpSettings']['path']
             for role, config in [('ru', ru), ('eu', eu)]}
    if any(not re.fullmatch(r'/[A-Za-z0-9_/-]+/', path) for path in paths.values()):
        raise ValueError('Unexpected XHTTP paths')
    if bridge['streamSettings']['xhttpSettings']['path'] != paths['eu_path']:
        raise ValueError('RU and EU disagree about the bridge XHTTP path')
    return dict(paths, clients=clients, bridge_uuid=bridge_id)


def copy_tree(source, destination):
    for path in source.rglob('*'):
        if path.is_symlink():
            raise ValueError('Backup site cannot contain symlinks')
    shutil.copytree(source, destination)


def seal(state, backup):
    if (backup / 'manifest.json').exists():
        raise ValueError('Backup is already sealed')
    ru, eu = [json.loads((backup / 'runtime' / (role + '.json')).read_text()) for role in ('ru', 'eu')]
    secret = live_secrets(ru, eu)
    settings = json.loads((state / 'settings.json').read_text())
    settings['clients'] = list(secret['clients'])
    validate(settings)
    write(backup / 'state/settings.json', settings)
    write(backup / 'state/secrets.json', secret)
    for name in ('id_ed25519', 'id_ed25519.pub'):
        write(backup / 'state' / name, (state / name).read_text())
    for role in ('ru', 'eu'):
        source = Path(settings[role].get('site_dir', ROOT / 'sites' / role)).resolve()
        copy_tree(source, backup / 'sites' / role)
    hashes = {}
    for path in sorted(backup.rglob('*')):
        path.chmod(0o700 if path.is_dir() else 0o600)
        if path.is_file():
            hashes[str(path.relative_to(backup))] = hashlib.sha256(path.read_bytes()).hexdigest()
    backup.chmod(0o700)
    write(backup / 'manifest.json', {'format': 1, 'files': hashes})


def verify_backup(backup):
    manifest = json.loads((backup / 'manifest.json').read_text())
    if manifest.get('format') != 1:
        raise ValueError('Unsupported backup format')
    required = {'runtime/ru.json', 'runtime/eu.json', 'state/settings.json', 'state/secrets.json',
                'state/id_ed25519', 'state/id_ed25519.pub', 'sites/ru/index.html', 'sites/eu/index.html'}
    if not required <= manifest['files'].keys():
        raise ValueError('Incomplete backup')
    actual = set()
    for path in backup.rglob('*'):
        if path.is_symlink():
            raise ValueError('Backup symlinks are not allowed')
        if path.is_file() and path != backup / 'manifest.json':
            actual.add(str(path.relative_to(backup)))
    if actual != set(manifest['files']):
        raise ValueError('Backup contains missing or unlisted files')
    for name, digest in manifest['files'].items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or '..' in relative.parts or '\\' in name:
            raise ValueError('Invalid backup path')
        path = backup / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('Backup checksum mismatch: ' + name)
    return manifest


def restore_state(backup, state, overrides):
    verify_backup(backup)
    if state.exists() and any(state.iterdir()):
        raise ValueError('Restore requires a new or empty --state directory')
    settings = json.loads((backup / 'state/settings.json').read_text())
    secret = json.loads((backup / 'state/secrets.json').read_text())
    actual = live_secrets(*[json.loads((backup / 'runtime' / (role + '.json')).read_text()) for role in ('ru', 'eu')])
    if secret != actual:
        raise ValueError('Saved credentials do not match the live configuration snapshot')
    for role in ('ru', 'eu'):
        settings[role].update(overrides.get(role, {}))
        settings[role]['site_dir'] = str(state / 'sites' / role)
    validate(settings)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ('secrets.json', 'id_ed25519', 'id_ed25519.pub'):
        write(state / name, (backup / 'state' / name).read_text())
    for role in ('ru', 'eu'):
        copy_tree(backup / 'sites' / role, state / 'sites' / role)
    # New servers get independently pinned host keys; old known_hosts is retained in the old state.
    prepare(state, settings)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['seal'])
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--backup', type=Path, required=True)
    args = parser.parse_args()
    seal(args.state.resolve(), args.backup.resolve())


if __name__ == '__main__':
    main()
