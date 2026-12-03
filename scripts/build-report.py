"""Build docs/REPORT.pdf from docs/REPORT.md.  Needs: pip install markdown playwright && playwright install chromium"""
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

DOCS = Path(__file__).resolve().parent.parent / "docs"
CSS = """
@page { size: A4; margin: 16mm 15mm 18mm; }
body { font: 10.5pt/1.5 "Segoe UI", "DejaVu Sans", Arial, sans-serif; color: #17213a; }
h1 { font-size: 22pt; margin: 0 0 2pt; color: #0e1830; }
h1 + p strong { font-size: 12.5pt; color: #3c4a6e; }
h2 { font-size: 14.5pt; color: #0e1830; border-bottom: 2px solid #a9b8ff; padding-bottom: 3pt; margin-top: 20pt; break-after: avoid; }
h3 { font-size: 12pt; color: #24355f; margin-top: 14pt; break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 8pt 0; font-size: 9.5pt; break-inside: avoid; }
th, td { border: 1px solid #cdd5e6; padding: 4pt 6pt; text-align: left; vertical-align: top; }
th { background: #eef1f8; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.8pt; background: #f1f3f8; padding: 0 2pt; border-radius: 2pt; }
pre { background: #0f1626; color: #e7ecf6; padding: 8pt 10pt; border-radius: 5pt; font-size: 8pt; line-height: 1.4; white-space: pre-wrap; break-inside: avoid; }
pre code { background: none; color: inherit; padding: 0; font-size: inherit; }
img { display: block; max-width: 100%; max-height: 225mm; margin: 8pt auto 2pt; border: 1px solid #cdd5e6; border-radius: 4pt; }
p:has(> img) { break-inside: avoid; margin: 0; }
.landscape { break-inside: avoid; }
.landscape img { width: 100%; max-height: none; border: 0; }
.cap { text-align: center; color: #56617d; font-size: 9pt; }
td { overflow-wrap: anywhere; }
td:first-child { overflow-wrap: normal; }
h3 + table { break-inside: auto; }
tr { break-inside: avoid; }
p > em:only-child { display: block; text-align: center; color: #56617d; font-size: 9pt; margin-bottom: 10pt; }
hr { border: 0; border-top: 1px solid #cdd5e6; }
"""

html = markdown.markdown((DOCS / "REPORT.md").read_text(), extensions=["tables", "fenced_code"])
page = f'<!DOCTYPE html><html><head><meta charset="utf-8"><base href="{DOCS.as_uri()}/"><style>{CSS}</style></head><body>{html}</body></html>'
tmp = DOCS / ".report.html"
tmp.write_text(page)
with sync_playwright() as p:
    browser = p.chromium.launch()
    pg = browser.new_page()
    pg.goto(tmp.as_uri(), wait_until="networkidle")
    pg.pdf(path=str(DOCS / "REPORT.pdf"), format="A4", print_background=True, display_header_footer=True,
           header_template="<span></span>",
           footer_template='<div style="font-size:8px;width:100%;text-align:center;color:#888">LinkLens DevOps mini project, page <span class="pageNumber"></span> of <span class="totalPages"></span></div>',
           margin={"top": "16mm", "bottom": "18mm", "left": "15mm", "right": "15mm"})
    browser.close()
tmp.unlink()
print("wrote", DOCS / "REPORT.pdf")
