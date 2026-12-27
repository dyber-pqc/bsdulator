#!/usr/bin/env python3
"""Embed src/lochs/dashboard/index.html into src/lochs/lochs_dashboard_html.h.

The dashboard page is edited as plain HTML; lochs serves it from this
generated header. Run after changing index.html:

    python3 scripts/embed_dashboard.py
"""
import os

here = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(here, '..', 'src', 'lochs', 'dashboard', 'index.html')
dst = os.path.join(here, '..', 'src', 'lochs', 'lochs_dashboard_html.h')

with open(src, encoding='utf-8') as f:
    html = f.read()


def literal(line):
    out = []
    for ch in line:
        if ch == '\\':
            out.append('\\\\')
        elif ch == '"':
            out.append('\\"')
        elif ch == '?':
            out.append('\\?')          # no trigraphs
        elif ord(ch) < 0x20 or ord(ch) == 0x7f:
            out.append('\\%03o' % ord(ch))
        elif ord(ch) > 0x7e:
            # UTF-8 bytes as octal escapes: the header stays ASCII
            out.extend('\\%03o' % b for b in ch.encode('utf-8'))
        else:
            out.append(ch)
    return '"' + ''.join(out) + '\\n"'


lines = html.split('\n')
if lines and lines[-1] == '':
    lines.pop()
body = '\n'.join(literal(l) for l in lines)
header = ('/*\n'
          ' * Lochs Desktop: the dashboard page, generated from\n'
          ' * src/lochs/dashboard/index.html by scripts/embed_dashboard.py.\n'
          ' * Do not edit by hand.\n'
          ' */\n\n'
          '#ifndef LOCHS_DASHBOARD_HTML_H\n'
          '#define LOCHS_DASHBOARD_HTML_H\n\n'
          'static const char DASHBOARD_HTML[] =\n' + body + ';\n\n'
          '#endif /* LOCHS_DASHBOARD_HTML_H */\n')
with open(dst, 'w', encoding='ascii', newline='\n') as f:
    f.write(header)
print('wrote %s (%d bytes of HTML)' % (os.path.relpath(dst), len(html.encode('utf-8'))))
