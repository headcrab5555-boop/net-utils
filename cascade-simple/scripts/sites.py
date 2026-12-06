#!/usr/bin/env python3
"""Build the two LLM-authored, self-contained Hugo sites and check local links."""
import argparse
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import unquote, urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[1]


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        self.urls.extend(value for key, value in attrs if key in ('href', 'src') and value)


def check(public):
    for page in public.rglob('*.html'):
        parser = Links()
        parser.feed(page.read_text())
        for value in parser.urls:
            parsed = urlsplit(value)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            target = public / urljoin('/' + str(page.relative_to(public)), unquote(parsed.path)).lstrip('/')
            if target.is_dir():
                target = target / 'index.html'
            if not target.is_file() or public.resolve() not in target.resolve().parents:
                raise ValueError(f'Broken local link in {page}: {value}')


def build(role):
    source = ROOT / 'site-source' / role
    data = json.loads((source / 'content.json').read_text())
    photo = json.loads((source / 'photo.json').read_text())
    if data['language'] != {'ru': 'ru', 'eu': 'en'}[role] or len(data['pages']) != 3:
        raise ValueError('Expected the node language and three complete articles')
    slugs = [page['slug'] for page in data['pages']]
    if len(set(slugs)) != 3 or any(not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', slug) for slug in slugs):
        raise ValueError('Invalid article slugs')
    binary = os.environ.get('HUGO') or shutil.which('hugo')
    if not binary:
        cached = ROOT.parent / 'cascade-setup/.cascade-sites/bin/hugo'
        if cached.exists():
            binary = str(cached)
        else:
            raise RuntimeError('Install Hugo or set HUGO to the executable path')
    work_root = ROOT / '.local/hugo'
    work_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=role + '-', dir=work_root) as temporary:
        work = Path(temporary)
        project = work / 'source'
        articles = project / 'content/notes'
        articles.mkdir(parents=True)
        shutil.copytree(ROOT / 'site-source/layouts', project / 'layouts')
        shutil.copytree(ROOT / 'site-source/static', project / 'static')
        (project / 'static/media').mkdir()
        shutil.copyfile(source / 'cover.jpg', project / 'static/media/cover.jpg')
        config = {
            'baseURL': '/', 'title': data['title'], 'locale': data['language'],
            'defaultContentLanguage': data['language'],
            'disableKinds': ['RSS', 'sitemap', 'taxonomy', 'term'],
            'outputs': {'home': ['HTML'], 'section': ['HTML'], 'page': ['HTML']},
            'params': {key: value for key, value in data.items() if key != 'pages'},
            'markup': {'goldmark': {'renderer': {'unsafe': False}}},
        }
        config['params']['photo'] = photo
        (project / 'hugo.json').write_text(json.dumps(config, ensure_ascii=False))
        (project / 'content/_index.md').write_text('+++\ntitle = "Home"\n+++\n')
        (articles / '_index.md').write_text(json.dumps({'title': data['collection']}, ensure_ascii=False) + '\n')
        for index, page in enumerate(data['pages']):
            meta = {key: page[key] for key in ('title', 'summary')}
            meta.update(weight=index + 1, category=page['category'])
            (articles / (page['slug'] + '.md')).write_text(json.dumps(meta, ensure_ascii=False) + '\n\n' + page['body'] + '\n')
        output = work / 'public'
        # No model or deployment secrets are passed to Hugo.
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(('SITE_LLM_', 'CASCADE_'))}
        subprocess.run([binary, '--source', project, '--destination', output, '--minify'], check=True, env=environment)
        check(output)
        for slug in slugs:
            if not (output / 'notes' / slug / 'index.html').is_file():
                raise ValueError('Missing generated article')
        destination = ROOT / 'sites' / role
        previous = ROOT / '.local/hugo' / (role + '-previous')
        if previous.exists():
            shutil.rmtree(previous)
        if destination.exists():
            destination.rename(previous)
        try:
            shutil.copytree(output, destination)
        except BaseException:
            if destination.exists():
                shutil.rmtree(destination)
            if previous.exists():
                previous.rename(destination)
            raise
        version = subprocess.run([binary, 'version'], check=True, capture_output=True, text=True).stdout.strip()
        report = {'role': role, 'title': data['title'], 'hugo': version,
                  'content_source': 'LLM-authored in the current Codex conversation',
                  'content_sha256': hashlib.sha256((source / 'content.json').read_bytes()).hexdigest(),
                  'pages': len(list(destination.rglob('*.html'))), 'links_checked': True}
        (source / 'build.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        print('Built', role, data['title'], '->', destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=['ru', 'eu', 'both'], default='both')
    args = parser.parse_args()
    for node in ('ru', 'eu') if args.role == 'both' else (args.role,):
        build(node)
