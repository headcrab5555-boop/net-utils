"""Offline tests and Ansible syntax checks without contacting any VPS."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from cascade import prepare

subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(ROOT / 'tests'), '-v'], check=True)
with tempfile.TemporaryDirectory(prefix='cascade-check-') as temporary:
    state = Path(temporary)
    prepare(state, {'ru': {'ip': '192.0.2.1', 'domain': 'ru.example.org'},
                    'eu': {'ip': '192.0.2.2', 'domain': 'eu.example.org'},
                    'email': 'admin@example.org', 'clients': ['me']})
    env = dict(os.environ, ANSIBLE_CONFIG=str(ROOT / 'ansible.cfg'), ANSIBLE_HOME=str(ROOT / '.local/ansible'))
    for playbook in sorted((ROOT / 'playbooks').glob('*.yml')):
        subprocess.run([ROOT / '.venv/bin/ansible-playbook', '-i', state / 'inventory.json',
                        playbook, '--syntax-check'], check=True, env=env, cwd=ROOT)
