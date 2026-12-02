#!/usr/bin/env python3
"""Build static vulnerability pages from vulns/sources.

Install: python -m pip install -r scripts/requirements-vulns.txt
Rebuild: python scripts/build_vulns.py
Original research files remain in ../vulns outside the website repository.
"""
from pathlib import Path
import html
import os
import re
from urllib.parse import urlsplit, unquote
import markdown
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'vulns'
SOURCES = BASE / 'sources'
COMPANIES = {'milesight': 'Milesight', 'inhand-networks': 'InHand Networks', 'tafe': 'TAFE and FieldBee'}

def rel(path, origin):
    return os.path.relpath(path, origin.parent)

def page(path, title, body, company=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    nav = [(ROOT / 'index.html', 'Home'), (BASE / 'index.html', 'Vulnerabilities')]
    if company:
        nav.append((BASE / company / 'index.html', COMPANIES[company]))
    links = ' | '.join(f'<a href="{rel(p, path)}">{label}</a>' for p, label in nav)
    footer = links + ' | <a href="#top">^ top</a>'
    output = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="author" content="n0tduck1e">
<title>{html.escape(title)} | n0tduck1e</title>
<link rel="alternate" type="application/rss+xml" title="quackland" href="{rel(ROOT / 'feed.xml', path)}">
<link rel="stylesheet" href="{rel(ROOT / 'style.css', path)}">
<link rel="stylesheet" href="{rel(BASE / 'vulns.css', path)}">
<link rel="stylesheet" href="{rel(ROOT / 'styles/dracula.css', path)}">
<script defer src="{rel(ROOT / 'js/highlight.pack.js', path)}"></script>
</head>
<body>
<nav aria-label="Breadcrumb">{links}</nav>
<main>{body}</main>
<footer>{footer}</footer>
<script>window.addEventListener('DOMContentLoaded', function () {{ if (window.hljs) hljs.highlightAll(); }});</script>
</body>
</html>
'''
    assert output.isascii(), path
    path.write_text(output, encoding='ascii')

sources = sorted(SOURCES.rglob('*.md'))
outputs = {p.resolve(): BASE / p.relative_to(SOURCES).with_suffix('.html') for p in sources}
parsed = {}
titles = {}
for source in sources:
    rendered = markdown.markdown(source.read_text(), extensions=['tables', 'fenced_code', 'toc', 'sane_lists'])
    soup = BeautifulSoup(rendered, 'html.parser')
    for el in soup.select('script, iframe, style'):
        el.decompose()
    heading = soup.find('h1')
    titles[source] = heading.get_text(' ', strip=True) if heading else source.stem
    parsed[source] = soup

for source, soup in parsed.items():
    output = outputs[source.resolve()]
    for a in list(soup.select('a[href]')):
        u = urlsplit(a['href'])
        if u.scheme or u.netloc:
            continue
        target = (source.parent / unquote(u.path)).resolve() if u.path else source.resolve()
        if target not in outputs and u.path:
            # Some older Milesight references predate the all_reports directory.
            matches = [p.resolve() for p in sources if p.name == Path(u.path).name and p.relative_to(SOURCES).parts[0] == source.relative_to(SOURCES).parts[0]]
            if len(matches) == 1:
                target = matches[0]
        if target in outputs:
            href = rel(outputs[target], output)
            if u.fragment:
                target_soup = parsed[next(p for p in sources if p.resolve() == target)]
                if target_soup.find(id=unquote(u.fragment)):
                    href += '#' + u.fragment
            a['href'] = href
        else:
            # Preserve reference labels without generating broken download links.
            a.unwrap()
    for table in soup.select('table'):
        wrap = soup.new_tag('div', attrs={'class': 'table-scroll', 'tabindex': '0', 'role': 'region', 'aria-label': 'Scrollable table'})
        table.wrap(wrap)
    page(output, titles[source], str(soup), source.relative_to(SOURCES).parts[0])

for company, name in COMPANIES.items():
    path = BASE / company / 'index.html'
    report_links = []
    for source in sources:
        relative = source.relative_to(SOURCES)
        if relative.parts[0] != company:
            continue
        item = f'<li><a href="{rel(outputs[source.resolve()], path)}">{html.escape(titles[source])}</a></li>'
        report_links.append(item)
    body = f'<h1>{name}</h1><p>Vulnerability research by n0tduck1e. Each report describes its testing scope, prerequisites, and limitations.</p>'
    body += '<h2>Writeups</h2><ul>' + '\n'.join(report_links) + '</ul>'
    page(path, name + ' vulnerability research', body)

body = '<h1>Vulnerability Research</h1><p>Writeups by n0tduck1e, grouped by company. Confirmation and deployment limits are documented in each report.</p><ul>'
for company, name in COMPANIES.items():
    body += f'<li><a href="{company}/index.html">{name}</a></li>'
body += '</ul>'
page(BASE / 'index.html', 'Vulnerability Research', body)
print(f'Built {len(sources)} writeups and 4 index pages.')
