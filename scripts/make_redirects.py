#!/usr/bin/env python3
"""Regenerate root redirect stubs for pages that moved into html/.

Each stub at the old root path forwards visitors to html/<name>.html,
so inbound links to the pre-restructure URLs keep working.
Run: python scripts/make_redirects.py
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TEMPLATE = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="refresh" content="0; url=html/{name}">
<link rel="canonical" href="html/{name}">
<title>moved</title>
</head>
<body>
<p>moved to <a href="html/{name}">html/{name}</a></p>
</body>
</html>
'''

pages = sorted((ROOT / 'html').glob('*.html'))
for page in pages:
    (ROOT / page.name).write_text(TEMPLATE.format(name=page.name), encoding='ascii')

# Remove stubs whose page no longer exists.
for stub in ROOT.glob('*.html'):
    if stub.name not in ('index.html', '404.html') and not (ROOT / 'html' / stub.name).exists():
        stub.unlink()

print('Wrote ' + str(len(pages)) + ' redirect stubs.')
