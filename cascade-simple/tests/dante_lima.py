#!/usr/bin/env python3
"""Standalone Dante integration test in a disposable Ubuntu Lima VM."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from cascade import write
from lima import ENV, LIMA_HOME, lima

NAME = 'cascade-simple-dante'
STATE = ROOT / '.local/dante-lab'


def shell(*args, **kwargs):
    return subprocess.run(['limactl', '--tty=false', 'shell', '--workdir=/', NAME, *args],
                          env=ENV, text=True, **kwargs)


def deploy(password, unchanged=False):
    credentials = STATE / 'credentials.json'
    write(credentials, {'dante_username': 'proxytest', 'dante_password': password})
    result = subprocess.run([ROOT / '.venv/bin/ansible-playbook', '-i', STATE / 'inventory.json',
                             ROOT / 'playbooks/dante.yml', '-e', '@' + str(credentials)],
                            cwd=ROOT, env=dict(os.environ, ANSIBLE_HOME=str(ROOT / '.local/ansible')),
                            text=True, capture_output=True)
    print(result.stdout, flush=True)
    if result.returncode:
        print(result.stderr, file=sys.stderr)
        raise RuntimeError('Dante deployment failed')
    if unchanged and re.findall(r'changed=(\d+)', result.stdout) != ['0']:
        raise AssertionError('Repeated deployment changed the server')


def probe(password, allowed=True, destination='1.1.1.2'):
    options = '' if password is None else 'proxy-user = "proxytest:' + password + '"\n'
    result = shell('curl', '--config', '-', '--silent', '--show-error', '--fail', '--max-time', '8',
                   '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:1080',
                   'http://' + destination + ':18081/', input=options, capture_output=True)
    if allowed:
        if result.returncode or 'dante-fixture' not in result.stdout:
            raise AssertionError('Authenticated request failed: ' + result.stderr)
    elif result.returncode == 0:
        raise AssertionError('Forbidden request succeeded')


def fixture():
    shell('sudo', 'ip', 'addr', 'add', '1.1.1.2/32', 'dev', 'lo', check=True)
    shell('sudo', 'systemd-run', '--unit=dante-fixture', '--collect', '/usr/bin/python3', '-m',
          'http.server', '18081', '--bind', '0.0.0.0', '--directory', '/var/tmp/dante-fixture', check=True)
    for _ in range(30):
        response = shell('curl', '--noproxy', '*', '--silent', '--fail', '--max-time', '2',
                         'http://1.1.1.2:18081/', capture_output=True)
        if response.returncode == 0 and 'dante-fixture' in response.stdout:
            return
        time.sleep(0.5)
    raise RuntimeError('HTTP fixture did not become ready')


def main():
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    LIMA_HOME.mkdir(parents=True, exist_ok=True)
    existing = [json.loads(line)['name'] for line in lima('list', '--json', capture=True).stdout.splitlines()]
    if NAME in existing:
        raise RuntimeError('Refusing to overwrite an existing Dante test VM')
    config = {
        'vmType': 'vz', 'arch': 'aarch64', 'images': [json.loads((ROOT / 'lab/image.json').read_text())],
        'cpus': 2, 'memory': '1GiB', 'disk': '8GiB', 'mounts': [],
        'containerd': {'system': False, 'user': False},
        'user': {'name': 'lima-admin', 'uid': 1000, 'home': '/home/lima-admin', 'shell': '/bin/bash'},
        'ssh': {'loadDotSSHPubKeys': False, 'forwardAgent': False, 'overVsock': False, 'localPort': 22353},
        'portForwards': [{'guestIP': '0.0.0.0', 'guestIPMustBeZero': False, 'proto': 'any',
                          'guestPortRange': [1, 65535], 'ignore': True}],
    }
    write(STATE / 'vm.yaml', config)
    report = {'passed': False, 'checks': []}
    try:
        lima('create', '--name=' + NAME, STATE / 'vm.yaml')
        lima('start', NAME)
        write(STATE / 'ssh.config', lima('show-ssh', '--format=config', NAME, capture=True).stdout)
        write(STATE / 'inventory.json', {'all': {'children': {'eu': {'hosts': {'dante-lab': {
            'ansible_host': 'lima-' + NAME, 'ansible_user': 'lima-admin',
            'ansible_ssh_common_args': '-F ' + str(STATE / 'ssh.config'),
        }}}}}})
        password = secrets.token_urlsafe(24)
        deploy(password)
        deploy(password, unchanged=True)
        report['checks'].append('install and idempotent redeploy')
        shell('sudo', 'mkdir', '-p', '/var/tmp/dante-fixture', check=True)
        shell('sudo', 'tee', '/var/tmp/dante-fixture/index.html', input='dante-fixture\n',
              stdout=subprocess.DEVNULL, check=True)
        fixture()
        probe(password)
        probe('invalid-password', allowed=False)
        probe(None, allowed=False)
        probe(password, allowed=False, destination='127.0.0.1')
        probe(password, allowed=False, destination='localhost')
        report['checks'].append('valid auth; bad/missing auth and private IP/domain rejected')
        shell('sudo', 'systemctl', 'stop', 'dante-fixture', check=True)
        shell('sudo', 'ip', 'addr', 'del', '1.1.1.2/32', 'dev', 'lo', check=True)
        replacement = secrets.token_urlsafe(24)
        deploy(replacement)
        deploy(replacement, unchanged=True)
        lima('stop', NAME)
        lima('start', NAME)
        shell('systemctl', 'is-active', 'danted', check=True)
        fixture()
        probe(replacement)
        probe(password, allowed=False)
        report['checks'].append('password rotation and service recovery after VM restart')
        report['passed'] = True
    except Exception:
        shell('sudo', 'journalctl', '-u', 'danted', '-u', 'dante-fixture', '-n', '60', '--no-pager')
        raise
    finally:
        (STATE / 'credentials.json').unlink(missing_ok=True)
        lima('delete', '--force', NAME)
        write(STATE / 'report.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
