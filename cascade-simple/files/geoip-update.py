#!/usr/bin/python3
"""Nightly GeoIP update. Run as a detached systemd service, never over SSH."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import urllib.request

BASE = Path('/opt/cascade-simple/geoip-auto')
CONFIG = Path('/etc/cascade-simple/xray.json')
UNIT = Path('/etc/systemd/system/cascade-simple-xray.service')
STATE = Path('/var/lib/cascade-simple/service-state/cascade-simple-xray.sha256')
SERVICE = 'cascade-simple-xray'
API = 'https://api.github.com/repos/v2fly/geoip/releases/latest'


def sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def atomic(path, data, mode=0o644):
    descriptor, name = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
            os.fchmod(target.fileno(), mode)
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60, **kwargs)


def binary():
    pid = run('systemctl', 'show', '--property=MainPID', '--value', SERVICE).stdout.strip()
    path = Path('/proc', pid, 'exe').resolve(strict=True)
    if not re.fullmatch(r'/opt/cascade-simple/xray-[0-9.]+/xray', str(path)):
        raise RuntimeError('Unexpected running Xray binary')
    environment = run('systemctl', 'show', '--property=Environment', '--value', SERVICE).stdout.strip()
    if environment != 'XRAY_LOCATION_ASSET=' + str(BASE):
        raise RuntimeError('Install the GeoIP auto-update playbook before running the updater')
    return path


def download(url, limit):
    media_type = 'application/vnd.github+json' if url == API else 'application/octet-stream'
    request = urllib.request.Request(url, headers={'User-Agent': 'cascade-simple-geoip', 'Accept': media_type})
    with urllib.request.urlopen(request, timeout=45) as response:
        content = response.read(limit + 1)
    if len(content) > limit:
        raise RuntimeError('GeoIP response exceeds size limit')
    return content


def latest():
    release = json.loads(download(API, 2 * 1024 * 1024))
    tag = release['tag_name']
    if not re.fullmatch(r'[0-9]{12,14}', tag) or release.get('draft') or release.get('prerelease'):
        raise RuntimeError('Unexpected GeoIP release')
    # Resolve latest once: the checksum and data must belong to the same tag.
    prefix = 'https://github.com/v2fly/geoip/releases/download/' + tag + '/'
    checksum = download(prefix + 'geoip.dat.sha256sum', 4096).decode().strip()
    match = re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?geoip\.dat', checksum)
    if not match:
        raise RuntimeError('Unexpected upstream SHA256 manifest')
    return tag, prefix + 'geoip.dat', match[1].lower()


def validate(candidate, executable):
    environment = dict(os.environ, XRAY_LOCATION_ASSET=str(candidate.parent))
    run(str(executable), 'run', '-test', '-config', str(CONFIG), env=environment)
    # EU's live routing need not reference RU. Explicitly load both required sets.
    probe = {'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
             'routing': {'rules': [{'type': 'field', 'ip': ['geoip:ru', 'geoip:private'], 'outboundTag': 'direct'}]}}
    path = candidate.parent / 'probe.json'
    path.write_text(json.dumps(probe))
    run(str(executable), 'run', '-test', '-config', str(path), env=environment)


def restart():
    run('systemctl', 'restart', SERVICE)
    # Require sustained readiness, not just systemd's initial active transition.
    pid = run('systemctl', 'show', '--property=MainPID', '--value', SERVICE).stdout.strip()
    for _ in range(5):
        time.sleep(1)
        run('systemctl', 'is-active', SERVICE)
        if pid == '0' or run('systemctl', 'show', '--property=MainPID', '--value', SERVICE).stdout.strip() != pid:
            raise RuntimeError('Xray process did not remain stable')
        if not Path('/run/cascade-simple/xhttp.sock').is_socket():
            raise RuntimeError('Xray Unix socket is not ready')


def record_applied(executable):
    # Same serialization as tasks/apply-service.yml. Avoid an unnecessary restart
    # at the next deploy/user add after a successful nightly update.
    paths = sorted(map(str, [CONFIG, UNIT, executable, BASE / 'geoip.dat']))
    value = ['restart', *paths, *(sha256(Path(path)) for path in paths)]
    fingerprint = hashlib.sha256(json.dumps(value).encode()).hexdigest()
    atomic(STATE, (fingerprint + '\n').encode(), 0o600)


def rollback(executable):
    atomic(BASE / 'geoip.dat', (BASE / 'previous.dat').read_bytes())
    restart()
    record_applied(executable)
    (BASE / 'pending.json').unlink()
    print('Restored previous GeoIP; Xray is healthy', flush=True)


def activate(candidate, tag, digest, executable):
    if sha256(candidate) != digest:
        raise RuntimeError('GeoIP SHA256 mismatch')
    validate(candidate, executable)
    atomic(BASE / 'previous.dat', (BASE / 'geoip.dat').read_bytes())
    atomic(BASE / 'pending.json', json.dumps({'tag': tag, 'sha256': digest}).encode())
    try:
        atomic(BASE / 'geoip.dat', candidate.read_bytes())
        restart()
        record_applied(executable)
    except Exception:
        rollback(executable)
        raise
    # The marker is cleared only after Xray has loaded the new file. If power
    # fails earlier, the next run conservatively restores the previous version.
    (BASE / 'pending.json').unlink()
    atomic(BASE / 'release.json', json.dumps({'tag': tag, 'sha256': digest}).encode())
    print('Activated GeoIP ' + tag + ' sha256=' + digest, flush=True)


def update():
    executable = binary()
    if (BASE / 'pending.json').exists():
        rollback(executable)
    tag, url, expected = latest()
    metadata = BASE / 'release.json'
    if metadata.exists() and tag < json.loads(metadata.read_text())['tag']:
        raise RuntimeError('Refusing an older upstream GeoIP release')
    if sha256(BASE / 'geoip.dat') == expected:
        print('GeoIP is current (' + tag + '); no restart', flush=True)
        return
    with tempfile.TemporaryDirectory(prefix='.download-', dir=BASE) as temporary:
        candidate = Path(temporary) / 'geoip.dat'
        candidate.write_bytes(download(url, 64 * 1024 * 1024))
        activate(candidate, tag, expected, executable)


def interrupted(signum, frame):
    raise RuntimeError('GeoIP update interrupted by signal ' + str(signum))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-daytime', action='store_true', help='Explicit override for integration tests or manual maintenance')
    args = parser.parse_args(argv)
    # Also guard delayed timer execution (e.g. a suspended VM resumed by day).
    if not args.allow_daytime and datetime.now(timezone.utc).hour != 1:
        print('Outside 04:00–05:00 Moscow maintenance window; skipping', flush=True)
        return
    signal.signal(signal.SIGTERM, interrupted)
    with (BASE / 'update.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Another GeoIP update is running', flush=True)
            return
        update()


if __name__ == '__main__':
    main()
