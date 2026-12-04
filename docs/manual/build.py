#!/usr/bin/env python3
"""Build the doronicum and qkdpki PDF manuals from the Markdown docs.

    python3 docs/manual/build.py [--version v0.0.6] [--out build/manuals]

Needs WeasyPrint and Markdown (pip install weasyprint markdown) and the fonts
Open Sans and Hack (Nerd Font Mono) installed. The manuals are for release
binaries and native use: Docker and build-from-source parts are left out.

- doronicum-manual-<version>.pdf: QUICKSTART.md as the first chapter (its
  one-process part replaced by a pointer to §2), DORONICUM.md, and README
  "Protocol compliance" and "Limitations" as appendices.
- qkdpki-manual-<version>.pdf: QKDPKI.md.
"""
import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

import markdown
from weasyprint import HTML

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
CSS = HERE / "manual.css"
LOGO = HERE / "xbc-logo.png"
# Page 1 of every manual (see NOTICE): the text is Apache-2.0, the XBC brand is not.
RIGHTS = ("doronicum documentation, Apache License 2.0. The XBC name, the XBC logo and the XBC corporate design "
          "(layout, colours, typography) are © 2026 XBC-Digital GmbH, all rights reserved, and not licensed under the "
          "Apache License 2.0. Redistributing this material unmodified is permitted; reusing the XBC logo or design elsewhere is not.")
FORBIDDEN = re.compile(r"docker|go build|make dist|\bslave\b(?!_SAE_ID)", re.I)


def native(md: str, img_dir: pathlib.Path) -> str:
    """Release binaries only: no Docker or source parts; links become text."""
    md = re.sub(r"<!-- (docker|source):begin -->.*?<!-- \1:end -->\n?", "", md, flags=re.S)
    md = "\n".join(l for l in md.split("\n") if not re.search(r"\[From source\]|With Docker, `make pki`", l))
    md = re.sub(r" Running the same setups with Docker,[^\n]*", "", md)  # DORONICUM.md intro
    md = re.sub(r"!\[([^\]]*)\]\((?:\.\./)?(?:docs/)?img/([^)]+)\)",
                lambda m: f"![{m[1]}]({(img_dir / m[2]).as_uri()})", md)
    md = re.sub(r"(?<!!)\[([^\]]+)\]\([^)]+\)", r"\1", md)
    return re.sub(r"(?m)^(\s*[-*] )(\d+)\. ", r"\1\2\\. ", md)  # "- 13. Title" stays text, not a new list


def shift(md: str, n: int) -> str:
    """Demote every heading by n levels, outside code fences."""
    out, fence = [], False
    for line in md.split("\n"):
        if line.startswith("```"):
            fence = not fence
        if not fence and re.match(r"#{1,5} ", line):
            line = "#" * n + line
        out.append(line)
    return "\n".join(out)


def section(md: str, heading: str) -> str:
    """The body of '## heading', without the heading line."""
    m = re.search(rf"(?ms)^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", md)
    if not m:
        sys.exit(f"README.md: no section '## {heading}'")
    return m.group(1)


def flag_tables(html: str) -> str:
    """class="wrap" for tables with long prose cells, class="long" for tall ones (see manual.css)."""
    cell_re = re.compile(r"<t[dh][^>]*>(.*?)</t[dh]>", re.S | re.I)
    row_re = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S | re.I)
    text = lambda c: len(re.sub(r"<[^>]+>", "", c).strip())

    def classes(m: "re.Match[str]") -> str:
        table = m.group(0)
        rows = row_re.findall(table)
        wide = any(any(text(c) > 38 for c in cell_re.findall(r)) or sum(text(c) for c in cell_re.findall(r)) > 78 for r in rows)
        cls = (["wrap"] if wide else []) + (["long"] if len(rows) > 12 else [])
        return table.replace("<table", f'<table class="{" ".join(cls)}"', 1) if cls else table

    return re.sub(r"<table.*?</table>", classes, html, flags=re.S | re.I)


def pdf(md: str, title: str, path: pathlib.Path) -> None:
    body = markdown.markdown(md, extensions=["extra", "sane_lists", "toc", "admonition"], output_format="html5")
    body = flag_tables(body).replace("<h2", '<h2 class="first"', 1)
    header = f'<div class="xbc-doc-header"><img src="{LOGO.as_uri()}" alt="XBC-Digital"><div class="meta">{title}</div></div>'
    meta = '<meta name="author" content="XBC-Digital GmbH"><meta name="copyright" content="© 2026 XBC-Digital GmbH">'
    html = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>{meta}</head>'
            f'<body>{header}<p class="xbc-doc-rights">{RIGHTS}</p>{body}</body></html>')
    HTML(string=html, base_url=str(HERE)).write_pdf(str(path), stylesheets=[str(CSS)])
    print("wrote", path)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--version", help="version in titles and file names (default: git describe)")
    ap.add_argument("--out", default=str(REPO / "build/manuals"), help="output directory")
    args = ap.parse_args()
    version = args.version or subprocess.run(["git", "describe", "--tags"], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version):  # it becomes part of the file names
        sys.exit(f"--version {version!r}: letters, digits, '.', '+', '-' only")
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        img_dir = pathlib.Path(tmp)
        for svg in (REPO / "docs/img").glob("*.svg"):  # drawings in the manual's fonts
            s = svg.read_text(encoding="utf-8")
            s = re.sub(r"font-family:\s*[^;\"}]*monospace[^;\"}]*", "font-family: 'Hack Nerd Font Mono', 'Hack', monospace", s)
            s = re.sub(r"font-family:\s*(?![^;\"}]*Hack)[^;\"}]*", "font-family: 'Open Sans', sans-serif", s)
            (img_dir / svg.name).write_text(s, encoding="utf-8")

        quick = (REPO / "docs/QUICKSTART.md").read_text(encoding="utf-8")
        quick = re.sub(r"(?ms)^### Even quicker: one process, no settings, curl\n.*?(?=^## )",
                       "### Even quicker\n\nOne process with no settings at all, over plain HTTP: §2 of this manual, \"A first look: one process\".\n\n", quick)
        quick = re.sub(r"(?m)^# doronicum quick start", "# Quick start", quick)
        manual = re.sub(r"\A# [^\n]*\n", "", (REPO / "docs/DORONICUM.md").read_text(encoding="utf-8"))
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        appendix = ("## Appendix A: Protocol compliance\n" + section(readme, "Protocol compliance")
                    + "\n## Appendix B: Limitations\n" + section(readme, "Limitations"))
        doronicum = shift(native(quick, img_dir), 1) + "\n\n" + native(manual, img_dir) + "\n\n" + native(appendix, img_dir)
        qkdpki = re.sub(r"\A# [^\n]*\n", "", native((REPO / "docs/QKDPKI.md").read_text(encoding="utf-8"), img_dir))

        for name, md in (("doronicum", doronicum), ("qkdpki", qkdpki)):
            hits = sorted({m.group(0).lower() for m in FORBIDDEN.finditer(md)})
            if hits:  # the manuals are for release binaries: no Docker, no building from source
                sys.exit(f"{name} manual: {', '.join(hits)} left in the text: mark it <!-- docker:begin/end --> or <!-- source:begin/end -->")
            pdf(md, f"{name} manual {version}", out / f"{name}-manual-{version}.pdf")
    return 0


if __name__ == "__main__":
    sys.exit(main())
