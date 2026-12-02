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

# Confirmed writing dates (year or year-month when the exact day is unknown).
# Unlisted pages fall back to their first git commit date.
DATES = {
    'html/Luke.html': '2019',
    'html/OneTwoSeven.html': '2019',
    'html/BrainFuck.html': '2020',
    'html/DEVEL.html': '2020',
    'html/Granny.html': '2020-03',
    'html/bof_From_Pwnable.kr.html': '2021',
    'html/codefest.html': '2021',
    'html/coin1_from_pwnable.kr.html': '2021',
    'html/Collision_From_Pwnable.kr.html': '2021',
    'html/flag_From_Pwnable.kr.html': '2021',
    'html/fd_from_Pwnable.kr.html': '2021',
    'html/Nasta_Solutions_0-10.html': '2021',
    'html/Orw_from_Pwnable.tw.html': '2021',
    'html/start_from_pwnabletw.html': '2021',
    'html/acimbotnet.html': '2021',
    'html/redline_stealer.html': '2021',
    'html/vaccine_maldoc.html': '2021-04',
    'html/strrat_malware.html': '2021-05',
    'html/peacenotwar.html': '2022-03',
    'html/raccoon-stealer-v2-latest-generation-raccoon-family.html': '2022-07-29',
    'html/security-advisory-apache-commons-text-remote-code-execution-vulnerability.html': '2022-10-18',
    'html/technical-analysis-rhadamanthys-obfuscation-techniques.html': '2023-02-21',
    'html/let_me_sleep_research.html': '2023',
    'html/the-harness-matters-ai-reverse-engineering.html': '2026-09-14',
    'html/why-reverse-engineering-agents-need-a-shared-workspace.html': '2026-11-09',
    'vulns/inhand-networks/REPORT-AUTHBYPASS.html': '2026-10-16',
    'vulns/inhand-networks/REPORT-RCE.html': '2026-10',
    'vulns/tafe/vid_number_leak_pii/report.html': '2026-11',
}
MILESIGHT_DATE = '2026-10'


def confirmed_date(path):
    key = path.relative_to(ROOT).as_posix()
    if key in DATES:
        value = DATES[key]
    elif key.startswith('vulns/milesight/'):
        value = MILESIGHT_DATE
    else:
        return None
    parts = [int(part) for part in value.split('-')]
    while len(parts) < 3:
        parts.append(1)
    return datetime(*parts)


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
        yield path, page_title(path), confirmed_date(path) or first_commit_date(path)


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
