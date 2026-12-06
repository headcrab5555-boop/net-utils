#!/usr/bin/env python3
"""Exercise user updates with the Ansible SSH connection inside the managed VPN."""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from cascade import ansible, artifacts, bootstrap, prepare, write
from lima import LIMA_HOME, NAMES, STATE, destroy, fixtures, instances, probe, shell, up


def tunnel_inventory():
    inventory = json.loads((STATE / 'inventory.json').read_text())
    # nc runs in the guest, through its separate Xray probe client. The VLESS
    # tunnel then reaches sshd on RU's local public-IP fixture. Restarting the
    # managed RU Xray therefore really destroys the Ansible SSH transport.
    proxy = shlex.join(['env', 'LIMA_HOME=' + str(LIMA_HOME), shutil.which('limactl'),
                       '--tty=false', 'shell', '--workdir=/', NAMES['ru'],
                       'nc', '-X', '5', '-x', '127.0.0.1:10808', '%h', '%p'])
    for role, address in [('ru', '5.255.255.5'), ('eu', '1.1.1.2')]:
        host = inventory['all']['children'][role]['hosts'][role]
        original_port = host['ansible_port']
        host.update(ansible_host=address, ansible_port=22)
        host['ansible_ssh_common_args'] = (inventory['all']['vars']['ansible_ssh_common_args']
            + ' -o HostKeyAlias=' + shlex.quote('[127.0.0.1]:' + str(original_port))
            + ' -o ProxyCommand=' + shlex.quote(proxy))
    destination = STATE / 'users-tunnel-inventory.json'
    write(destination, inventory)
    return destination


def play(name, inventory=None, unchanged=False, extra_vars=None):
    try:
        result = ansible(STATE, name, inventory=inventory or tunnel_inventory(), capture=True, extra_vars=extra_vars)
    except subprocess.CalledProcessError as error:
        print(error.stdout, error.stderr, flush=True)
        raise
    print(result.stdout, flush=True)
    if unchanged and any(value != '0' for value in re.findall(r'changed=(\d+)', result.stdout)):
        raise AssertionError('Repeated playbook changed the server: ' + name)


def update(unchanged=False):
    play('users.yml', unchanged=unchanged)


def pid(role, unit):
    return shell(role, 'systemctl', 'show', '--property=MainPID', '--value', unit, capture=True).stdout.strip()


def main():
    os.umask(0o077)
    if set(instances()).intersection(NAMES.values()):
        raise RuntimeError('Refusing to overwrite an existing two-node Lima lab')
    report = {'started_at': time.time(), 'passed': False, 'checks': []}
    try:
        print('Creating disposable Ubuntu nodes', flush=True)
        passwords = up()
        bootstrap(STATE, passwords)
        (STATE / 'bootstrap-passwords.json').unlink(missing_ok=True)
        artifacts(['aarch64'])
        ansible(STATE, 'site.yml')
        shell('ru', 'sudo', 'apt-get', 'install', '-y', 'netcat-openbsd')
        fixtures()
        probe('1.1.1.2', 'eu')
        print('Deploying changed Xray and nginx configs through VPN SSH on both nodes', flush=True)
        proxy_inventory = tunnel_inventory()
        data = json.loads(proxy_inventory.read_text())
        for role in NAMES:
            host = data['all']['children'][role]['hosts'][role]
            host['xray_config']['log']['loglevel'] = 'error'
            host['site_root'] += '-tunnel-test'
        write(proxy_inventory, data)
        play('site.yml', inventory=proxy_inventory)
        play('site.yml', inventory=proxy_inventory, unchanged=True)
        play('root-password.yml', extra_vars={'root_password_hosts': 'ru:eu'})
        play('root-password.yml', unchanged=True, extra_vars={'root_password_hosts': 'ru:eu'})
        play('bootstrap.yml', unchanged=True)
        report['checks'].append('changed RU/EU Xray and nginx deployment, root SSH policy, bootstrap through VPN SSH; idempotent repeats')
        settings = json.loads((STATE / 'settings.json').read_text())
        baseline = json.loads((STATE / 'secrets.json').read_text())
        unaffected = {(role, unit): pid(role, unit) for role, unit in
                      [('ru', 'nginx'), ('eu', 'nginx'), ('eu', 'cascade-simple-xray')]}

        print('Adding user through the VPN SSH tunnel', flush=True)
        settings['clients'].append('lab-over-vpn')
        prepare(STATE, settings)
        previous = pid('ru', 'cascade-simple-xray')
        update()
        assert pid('ru', 'cascade-simple-xray') != previous
        update(unchanged=True)
        fixtures('lab-over-vpn')
        probe('1.1.1.2', 'eu')
        fixtures()
        report['checks'].append('add via VPN-carried SSH; new user authenticated; repeated add changed=0')

        print('Recovering a stale applied fingerprint with unchanged target config', flush=True)
        shell('ru', 'sudo', 'truncate', '-s', '0', '/var/lib/cascade-simple/service-state/cascade-simple-xray.sha256')
        previous = pid('ru', 'cascade-simple-xray')
        update()
        assert pid('ru', 'cascade-simple-xray') != previous
        update(unchanged=True)
        report['checks'].append('stale applied fingerprint forces restart even with unchanged target files; successful state recorded')

        # Keep the removed profile for a negative authentication check.
        removed = STATE / 'removed-profile.json'
        write(removed, (STATE / 'clients/lab-over-vpn.json').read_text())
        print('Revoking user through the VPN SSH tunnel', flush=True)
        settings['clients'].remove('lab-over-vpn')
        prepare(STATE, settings)
        update()
        update(unchanged=True)
        # Reuse the lab client transport (local address and lab CA), changing
        # only its UUID to the revoked one.
        config = json.loads((STATE / 'probe-client.json').read_text())
        revoked = json.loads(removed.read_text())['outbounds'][0]['settings']['vnext'][0]['users'][0]['id']
        config['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'] = revoked
        write(STATE / 'probe-client.json', config)
        ansible(STATE, 'lab-fixtures.yml')
        probe('1.1.1.2', blocked=True)
        fixtures()
        probe('1.1.1.2', 'eu')
        assert json.loads((STATE / 'secrets.json').read_text()) == baseline
        for (role, unit), original_pid in unaffected.items():
            assert pid(role, unit) == original_pid, (role, unit)
        report['checks'].append('revoke via VPN-carried SSH; revoked profile rejected; other UUIDs and EU/nginx PIDs unchanged')
        print('Running optional Dante playbook through VPN SSH to EU', flush=True)
        credentials = STATE / 'dante-test-credentials.json'
        write(credentials, {'dante_username': 'proxytest', 'dante_password': secrets.token_urlsafe(24)})
        for repeat in (False, True):
            result = subprocess.run([ROOT / '.venv/bin/ansible-playbook', '-i', tunnel_inventory(),
                                     ROOT / 'playbooks/dante.yml', '-e', '@' + str(credentials)],
                                    cwd=ROOT, env=dict(os.environ, ANSIBLE_HOME=str(ROOT / '.local/ansible')),
                                    capture_output=True, text=True)
            print(result.stdout, result.stderr, flush=True)
            result.check_returncode()
            if repeat:
                assert re.findall(r'changed=(\d+)', result.stdout) == ['0']
        credentials.unlink()
        report['checks'].append('optional Dante install and idempotent repeat over VPN SSH')
        print('Rebooting disposable nodes through VPN SSH, EU then RU', flush=True)
        play('reboot.yml')
        play('verify.yml', unchanged=True)
        probe('1.1.1.2', 'eu')
        backup = STATE / 'backups' / ('vpn-management-' + str(time.time_ns()))
        play('backup.yml', extra_vars={'backup_directory': str(backup)})
        from backup import verify_backup
        verify_backup(backup)
        report['checks'].append('reboot/reconnect EU then RU; verify and complete live backup through VPN SSH')
        report['passed'] = True
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        (STATE / 'dante-test-credentials.json').unlink(missing_ok=True)
        destroy()
        report.update(cleanup=True, finished_at=time.time())
        write(STATE / 'management-report.json', report)
        print(json.dumps(report, indent=2), flush=True)


if __name__ == '__main__':
    main()
