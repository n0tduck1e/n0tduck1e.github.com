#!/usr/bin/env python3
"""Generate feed.xml (RSS 2.0) from the site's article pages.

Articles are the root post pages plus the vulnerability writeups; index,
contact, resume, and 404 pages are excluded. Each item's date is the commit
that first added the page. Run: python scripts/make_feed.py
"""
import html
import re
import subprocess
from datetime import datetime
from email.utils import format_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = 'https://n0tduck1e.github.io/'
DESCRIPTION = 'quackland - malware research, reverse engineering, and CTF writeups'
SKIP_ROOT = {'contact.html', 'resume.html'}


def ascii_text(value):
    return value.encode('ascii', 'xmlcharrefreplace').decode()


def page_title(path):
    text = path.read_text(encoding='utf-8', errors='replace')
    match = re.search(r'<h1[^>]*>(.*?)</h1>', text, re.S)
    if not match:
        return path.stem
    plain = html.unescape(re.sub(r'<[^>]+>', '', match.group(1))).strip()
    return ascii_text(plain)


def first_commit_date(path):
    candidates = [path.relative_to(ROOT).as_posix()]
    if path.parent == ROOT / 'html':
        candidates.append(path.name)  # pre-restructure location
    for candidate in candidates:
        output = subprocess.run(
            ['git', 'log', '--follow', '--diff-filter=A', '--format=%cI', '--',
             candidate],
            cwd=ROOT, capture_output=True, text=True,
        ).stdout.split()
        if output:
            return datetime.fromisoformat(output[-1])
    return None


def articles():
    pages = [p for p in sorted((ROOT / 'html').glob('*.html')) if p.name not in SKIP_ROOT]
    pages += [p for p in sorted((ROOT / 'vulns').rglob('*.html'))
              if p.name != 'index.html']
    for path in pages:
        yield path, page_title(path), first_commit_date(path)


entries = []
for path, title, date in articles():
    link = SITE + path.relative_to(ROOT).as_posix()
    parts = [
        '<title>' + html.escape(title, quote=False) + '</title>',
        '<link>' + link + '</link>',
        '<guid>' + link + '</guid>',
    ]
    if date:
        parts.append('<pubDate>' + format_datetime(date.astimezone()) + '</pubDate>')
    entries.append((date or datetime.min, '<item>\n' + '\n'.join(parts) + '\n</item>'))

entries.sort(key=lambda entry: entry[0], reverse=True)
feed = '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n<channel>\n'
feed += '<title>quackland</title>\n<link>' + SITE + '</link>\n'
feed += '<description>' + DESCRIPTION + '</description>\n'
feed += '\n'.join(item for _, item in entries) + '\n</channel>\n</rss>\n'
assert feed.isascii()
(ROOT / 'feed.xml').write_text(feed, encoding='ascii')
print('Wrote feed.xml with ' + str(len(entries)) + ' items.')
