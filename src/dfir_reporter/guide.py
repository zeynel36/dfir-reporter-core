"""The Turkish user guide as an offline HTML page the desktop app can open.

``docs/KULLANIM_KILAVUZU.md`` is rendered to ``resources/guide/index.html``
(with its screenshots) by the Windows build (``python -m dfir_reporter.guide``),
so the installed app opens the guide without a network or a Markdown viewer.
In a source checkout the page is rendered on first use into a temp folder.

The renderer covers exactly what the guide uses — headings, paragraphs, lists
(with indented continuation lines), tables, fenced code, block quotes, rules,
images, links, autolinks, ``code``, **bold** and *italic* — and escapes
everything else. No dependency, nothing fetched.
"""

from __future__ import annotations

import html
import re
import shutil
import sys
import tempfile
from pathlib import Path

GUIDE_NAME = "KULLANIM_KILAVUZU.md"
_INLINE_CODE = re.compile(r"`([^`]+)`")
_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_AUTOLINK = re.compile(r"&lt;(https?://[^\s&]+)&gt;")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITALIC = re.compile(r"(?<![*\w])\*(?!\s)(.+?)(?<!\s)\*(?![*\w])")
_ORDERED = re.compile(r"^(\d+)\.\s+(.*)$")
_STYLE = """
body{font-family:"Segoe UI",Arial,sans-serif;max-width:880px;margin:2rem auto;padding:0 1rem;
color:#1f2733;background:#fff;line-height:1.55}
h1,h2,h3,h4{color:#16324f;line-height:1.25}h1{border-bottom:2px solid #16324f;padding-bottom:.3rem}
h2{margin-top:2.2rem;border-bottom:1px solid #d5dde7;padding-bottom:.2rem}
code{background:#f1f4f8;padding:.1rem .3rem;border-radius:3px;font-size:.92em}
pre{background:#f1f4f8;padding:.8rem;border-radius:5px;overflow-x:auto}pre code{padding:0}
table{border-collapse:collapse;margin:1rem 0;width:100%}th,td{border:1px solid #d5dde7;
padding:.35rem .55rem;text-align:left;vertical-align:top}th{background:#eef2f7}
blockquote{border-left:4px solid #9fb3c8;margin:1rem 0;padding:.2rem 1rem;color:#3d4a5c}
img{max-width:100%;border:1px solid #d5dde7;border-radius:4px}hr{border:0;border-top:1px solid #d5dde7}
@media (prefers-color-scheme:dark){body{background:#14181f;color:#dde3ea}h1,h2,h3,h4{color:#9cc3ef}
code,pre{background:#222a35}th{background:#222a35}th,td,img,hr{border-color:#36404d}
blockquote{color:#b8c2cf}}
"""


def _inline(text: str) -> str:
    # Code spans first, as placeholders: emphasis may wrap them ("**read `x` here**").
    codes: list[str] = []

    def keep(match: re.Match) -> str:
        codes.append(f"<code>{html.escape(match.group(1))}</code>")
        return f"\x00{len(codes) - 1}\x00"

    part = html.escape(_INLINE_CODE.sub(keep, text), quote=False)
    part = _IMAGE.sub(lambda m: f'<img src="{html.escape(m.group(2))}" '
                                f'alt="{html.escape(m.group(1))}">', part)
    part = _LINK.sub(lambda m: f'<a href="{html.escape(m.group(2))}">{m.group(1)}</a>', part)
    part = _AUTOLINK.sub(r'<a href="\1">\1</a>', part)
    part = _BOLD.sub(r"<strong>\1</strong>", part)
    part = _ITALIC.sub(r"<em>\1</em>", part)
    return re.sub("\x00(\\d+)\x00", lambda m: codes[int(m.group(1))], part)


def _row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def render(markdown: str, title: str = "DFIR Reporter — Kullanım Kılavuzu") -> str:
    """The guide's Markdown as one self-contained HTML page."""
    lines = markdown.splitlines()
    out: list[str] = []
    paragraph: list[str] = []
    i = 0

    def flush() -> None:
        if paragraph:
            out.append(f"<p>{_inline(' '.join(paragraph))}</p>")
            paragraph.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            flush()
            i += 1
            continue
        if stripped.startswith("```"):
            flush()
            code = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
            i += 1
            continue
        heading = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if heading:
            flush()
            level = len(heading.group(1))
            anchor = re.sub(r"[^\w]+", "-", heading.group(2).lower()).strip("-")
            out.append(f'<h{level} id="{anchor}">{_inline(heading.group(2))}</h{level}>')
            i += 1
            continue
        if re.fullmatch(r"-{3,}|\*{3,}", stripped):
            flush()
            out.append("<hr>")
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and re.fullmatch(
                r"\|?[\s:|-]+\|?", lines[i + 1].strip()):
            flush()
            head = _row(stripped)
            body = []
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                body.append(_row(lines[i]))
                i += 1
            out.append("<table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in head)
                       + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row)
                                 + "</tr>" for row in body)
                       + "</tbody></table>")
            continue
        if stripped.startswith(">"):
            flush()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip()[1:].strip())
                i += 1
            out.append(f"<blockquote><p>{_inline(' '.join(quote))}</p></blockquote>")
            continue
        bullet = re.match(r"^[-*]\s+(.*)$", stripped)
        ordered = _ORDERED.match(stripped)
        if (bullet or ordered) and not line.startswith((" ", "\t")):
            flush()
            tag = "ul" if bullet else "ol"
            items: list[str] = []
            while i < len(lines):
                current = lines[i]
                start = (re.match(r"^[-*]\s+(.*)$", current) if tag == "ul"
                         else _ORDERED.match(current))
                if start:
                    items.append(start.group(1) if tag == "ul" else start.group(2))
                elif current.startswith((" ", "\t")) and current.strip() and items:
                    items[-1] += " " + current.strip()
                else:
                    break
                i += 1
            out.append(f"<{tag}>" + "".join(f"<li>{_inline(item)}</li>" for item in items)
                       + f"</{tag}>")
            continue
        paragraph.append(stripped)
        i += 1
    flush()
    return ("<!doctype html>\n<html lang=\"tr\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
            f"<body>\n{chr(10).join(out)}\n</body></html>\n")


def build(source: Path, target_dir: Path) -> Path:
    """Render ``source`` (the guide) into ``target_dir/index.html`` and copy the
    screenshots it references next to it."""
    target_dir.mkdir(parents=True, exist_ok=True)
    text = source.read_text(encoding="utf-8")
    for match in _IMAGE.finditer(text):
        image = (source.parent / match.group(2)).resolve()
        if image.is_file() and source.parent.resolve() in image.parents:
            destination = target_dir / match.group(2)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(image, destination)
    page = target_dir / "index.html"
    page.write_text(render(text), encoding="utf-8")
    return page


def _repo_guide() -> Path | None:
    candidate = Path(__file__).resolve().parents[2] / "docs" / GUIDE_NAME
    return candidate if candidate.is_file() else None


def guide_page() -> Path | None:
    """The guide page to open: the one bundled with the app, else rendered from
    the source checkout's ``docs`` into a temp folder; ``None`` if neither."""
    bundled = Path(__file__).resolve().parent / "resources" / "guide" / "index.html"
    if bundled.is_file():
        return bundled
    source = _repo_guide()
    if source is None:
        return None
    return build(source, Path(tempfile.gettempdir()) / "dfir_reporter_guide")


def main() -> int:
    """``python -m dfir_reporter.guide`` — render the bundled guide (build step)."""
    source = _repo_guide()
    if source is None:
        print("docs/KULLANIM_KILAVUZU.md not found", file=sys.stderr)
        return 1
    page = build(source, Path(__file__).resolve().parent / "resources" / "guide")
    print(page)
    return 0


if __name__ == "__main__":
    sys.exit(main())
