"""HTML -> PDF for the Atlassian connectors, on pdfme.

Pages and issues are uploaded as PDF, not HTML: the evaluator expects PDF.

pdfme (MIT) lays out a document described as plain data: paragraphs of styled
runs, tables, and nested content boxes. It has no HTML engine, so this module
maps the markup that Confluence ``export_view`` and the composed Jira HTML
produce onto that structure: headings, paragraphs, lists, tables, preformatted
blocks, and inline bold, italic, underline, code and links. Anything else is
kept as text.

Images are never loaded. ``<img src>`` is page-controlled: a renderer that
followed it would read whatever local path or URL a page names, from the host
running the bridge. An image becomes its alt text instead.

Three pdfme behaviours are handled here rather than patched in the library:

* Fonts are registered in class-level state shared by every document in the
  process. Rendering holds a lock and resets that state per document, so a
  second document, or a second worker thread, cannot see the first one's fonts.
* A TrueType font is embedded whole (DejaVu Sans is ~700 KB per face). Each face
  is subset to the characters the document uses before pdfme sees it, which
  keeps a typical page in the tens of kilobytes.
* Its ToUnicode map cannot express characters outside the Basic Multilingual
  Plane (emoji and the like), and writes an invalid entry for them. Those
  characters are replaced with U+FFFD before rendering, so the text layer --
  what the evaluator reads -- stays valid.
"""

from __future__ import annotations

import hashlib
import io
import os
import pathlib
import re
import tempfile
import threading
from dataclasses import dataclass, field
from html.parser import HTMLParser

#: Unicode font. pdfme's standard fonts are latin-1 only, and the Jira composer
#: emits an em-dash for empty fields. DejaVu covers Atlassian's typographic
#: range but has no CJK glyphs, so Chinese, Japanese and Korean text renders as
#: missing-glyph boxes.
#:
#: Overridable via ASSURANCE_FONT_DIR because a Lambda container has no
#: /usr/share/fonts; a deployment bundles the TTFs alongside the code.
_FONT_DIR = pathlib.Path(
    os.environ.get("ASSURANCE_FONT_DIR") or "/usr/share/fonts/dejavu"
)
_FAMILY = "dv"
_FACES = {
    "n": "DejaVuSans.ttf",
    "b": "DejaVuSans-Bold.ttf",
    "i": "DejaVuSans-Oblique.ttf",
    "bi": "DejaVuSans-BoldOblique.ttf",
}

_BLOCK = {
    "p", "div", "section", "article", "header", "footer", "main", "nav", "aside",
    "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "table", "pre",
    "blockquote", "hr", "dl", "dt", "dd", "figure", "figcaption", "colgroup",
}
#: Content never rendered: not document text.
_DROP = {"script", "style", "head", "title", "noscript", "template", "svg", "object", "iframe"}
_VOID = {"br", "hr", "img", "col", "meta", "link", "input", "wbr", "source", "area", "base", "embed"}
_WS = re.compile(r"\s+")
_NON_BMP = re.compile("[\U00010000-\U0010FFFF]")
_HEADING_SIZE = {"h1": 17, "h2": 14, "h3": 12, "h4": 11, "h5": 10.5, "h6": 10}
_LIST_INDENT = 14

#: pdfme keeps fonts in class attributes, so rendering is one document at a time.
_LOCK = threading.Lock()


class PdfRenderError(Exception):
    """The HTML could not be rendered to PDF. Callers skip; documents are
    uploaded as PDF, not HTML."""


@dataclass
class _Node:
    tag: str
    attrs: dict = field(default_factory=dict)
    children: list = field(default_factory=list)   # _Node | str


class _TreeBuilder(HTMLParser):
    """Tolerant HTML -> _Node tree. Unclosed tags close with their parent."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Node("root")
        self.stack = [self.root]
        self.dropping = 0

    def handle_starttag(self, tag, attrs):
        if self.dropping or tag in _DROP:
            if tag not in _VOID:
                self.dropping += 1
            return
        node = _Node(tag, dict(attrs))
        self.stack[-1].children.append(node)
        if tag not in _VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        if self.dropping or tag in _DROP:
            return
        self.stack[-1].children.append(_Node(tag, dict(attrs)))

    def handle_endtag(self, tag):
        if self.dropping:
            if tag in _DROP or tag not in _VOID:
                self.dropping -= 1
            return
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        if not self.dropping and data:
            self.stack[-1].children.append(data)


def _rows(table: _Node):
    """<tr> elements of a table, through thead/tbody/tfoot, not into nested tables."""
    for child in table.children:
        if not isinstance(child, _Node):
            continue
        if child.tag == "tr":
            yield child
        elif child.tag in ("thead", "tbody", "tfoot"):
            yield from (c for c in child.children if isinstance(c, _Node) and c.tag == "tr")


def _text(node: _Node | str) -> str:
    if isinstance(node, str):
        return node
    if node.tag == "br":
        return "\n"
    return "".join(_text(c) for c in node.children)


# -- HTML tree -> pdfme document ------------------------------------------------

def _clean(text: str) -> str:
    return _NON_BMP.sub("�", text)


def _runs(node: _Node | str, style: dict) -> list:
    """Inline content as pdfme runs: plain strings or {".": text, "style": ...}."""
    if isinstance(node, str):
        # Collapse whitespace the way a browser does, but keep the boundary
        # space: "the <code>x</code> and" must not become "thexand".
        text = _clean(_WS.sub(" ", node))
        if not text:
            return []
        return [{".": text, "style": dict(style)} if style else text]
    tag = node.tag
    if tag == "br":
        return ["\n"]
    if tag == "img":
        alt = _clean((node.attrs.get("alt") or node.attrs.get("title") or "").strip())
        return [f"[Image: {alt}]" if alt else "[Image]"]
    st = dict(style)
    if tag in ("b", "strong"):
        st["b"] = True
    elif tag in ("i", "em"):
        st["i"] = True
    elif tag in ("u", "ins"):
        st["u"] = True
    elif tag in ("code", "kbd", "samp", "tt"):
        st["bg"] = 0.92
    href = (node.attrs.get("href") or "").strip() if tag == "a" else ""
    link = href if href.startswith(("http://", "https://", "mailto:")) else None
    if link:
        st["c"] = "blue"
    out = []
    for child in node.children:
        for run in _runs(child, st):
            if link and run != "\n":
                run = run if isinstance(run, dict) else {".": run, "style": dict(st)}
                run["uri"] = link
            out.append(run)
    return out


def _paragraph(runs: list, style: dict | None = None) -> dict | None:
    def text(r):
        return r if isinstance(r, str) else r["."]
    if not "".join(text(r) for r in runs).strip():
        return None
    # Leading and trailing whitespace of a block is not content.
    first, last = runs[0], runs[-1]
    if isinstance(first, str):
        runs[0] = first.lstrip()
    else:
        first["."] = first["."].lstrip()
    if isinstance(last, str):
        runs[-1] = last.rstrip()
    else:
        last["."] = last["."].rstrip()
    para = {".": [r for r in runs if text(r)]}
    if style:
        para["style"] = dict(style)
    return para


class _Builder:
    def blocks(self, node: _Node, style: dict | None = None, depth: int = 0) -> list:
        out: list = []
        run: list = []

        def flush():
            para = _paragraph(run, style)
            run.clear()
            if para:
                out.append(para)

        for child in node.children:
            if isinstance(child, str) or child.tag not in _BLOCK:
                run.extend(_runs(child, {}))
                continue
            flush()
            out.extend(self.block(child, depth, style))
        flush()
        return out

    def block(self, node: _Node, depth: int, style: dict | None = None) -> list:
        """One block element. ``style`` is inherited from enclosing blocks --
        a blockquote's tint, a term's bold -- and applies to every paragraph
        beneath it. Headings, preformatted text and tables keep their own."""
        tag = node.tag
        if tag in _HEADING_SIZE:
            size = _HEADING_SIZE[tag]
            para = _paragraph(_runs(node, {}), {
                "s": size, "b": True, "margin_top": size * 0.5, "margin_bottom": size * 0.25})
            return [para] if para else []
        if tag in ("ul", "ol"):
            return self.listing(node, ordered=tag == "ol", depth=depth, style=style)
        if tag == "table":
            return self.table(node)
        if tag == "pre":
            text = _clean(_text(node)).strip("\n")
            return [{".": text, "style": {"s": 8.5, "bg": 0.95}}] if text.strip() else []
        if tag == "hr":
            return [{".": "─" * 40, "style": {"c": 0.6}}]
        if tag == "blockquote":
            inner = self.blocks(node, {**(style or {}), "c": 0.3}, depth)
            return [{"style": {"margin_left": _LIST_INDENT}, "content": inner}] if inner else []
        if tag == "dt":
            return self.blocks(node, {**(style or {}), "b": True}, depth)
        if tag == "colgroup":
            return []
        return self.blocks(node, style, depth)

    def listing(self, node: _Node, ordered: bool, depth: int, style: dict | None = None) -> list:
        out: list = []
        number = 0
        for child in node.children:
            if not isinstance(child, _Node):
                continue
            if child.tag in ("ul", "ol"):
                out.extend(self.listing(child, child.tag == "ol", depth + 1, style))
                continue
            items = self.blocks(child, style, depth + 1)
            if not items:
                continue
            # Only rendered items take a number: an empty <li> must not leave a gap.
            number += 1
            marker = f"{number}. " if ordered else "• "
            # The marker goes on the item's first paragraph; anything after it
            # (a nested list, a second paragraph) follows inside the same box.
            head = items[0]
            if ".:" not in head and "." in head:
                head.setdefault("style", {}).update(
                    {"list_text": marker, "list_indent": _LIST_INDENT})
            else:
                items.insert(0, {".": marker.strip()})
            out.append({"style": {"margin_left": _LIST_INDENT * depth}, "content": items})
        return out

    def table(self, node: _Node) -> list:
        rows = []
        for tr in _rows(node):
            cells = [c for c in tr.children if isinstance(c, _Node) and c.tag in ("td", "th")]
            if not cells:
                continue
            row = []
            for cell in cells:
                content = self.blocks(cell, {"b": True} if cell.tag == "th" else None) or [" "]
                row.append({"style": {"s": 9, "cell_fill": 0.94 if cell.tag == "th" else None},
                            "content": content})
            rows.append(row)
        if not rows:
            return []
        width = max(len(r) for r in rows)
        for r in rows:
            # A fresh dict per padding cell: pdfme may annotate cells in place.
            r.extend({"content": [" "]} for _ in range(width - len(r)))
            for cell in r:
                if cell.get("style", {}).get("cell_fill") is None:
                    cell.get("style", {}).pop("cell_fill", None)
        return [{"widths": [1] * width, "style": {"border_width": 0.5, "margin_bottom": 6},
                 "table": rows}]


def _used_characters(document: object) -> set[str]:
    chars: set[str] = set()

    def walk(o):
        if isinstance(o, str):
            chars.update(o)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(document)
    # Printable ASCII is always in the subset: pdfme measures and escapes text
    # character by character, and a character outside the subset fails to encode.
    # So are the list markers, the rule and the replacement character.
    chars.update(chr(c) for c in range(0x20, 0x7F))
    chars.update("•─�")
    return chars


def _subset_fonts(chars: set[str], into: pathlib.Path) -> dict[str, str]:
    """Write each DejaVu face subset to ``chars``; return mode -> path."""
    import logging

    from fontTools import subset
    from fontTools.ttLib import TTFont

    # The subsetter logs every table it drops; real failures raise.
    logging.getLogger("fontTools").setLevel(logging.ERROR)

    unicodes = sorted({ord(c) for c in chars if ord(c) <= 0xFFFF and c not in "\n\r\t"})
    paths = {}
    for mode, name in _FACES.items():
        options = subset.Options()
        options.layout_features = []      # pdfme does no shaping
        options.notdef_outline = True     # a missing glyph shows as a box
        options.name_IDs = ["*"]
        options.drop_tables += ["DSIG", "FFTM"]
        font = TTFont(str(_FONT_DIR / name), recalcTimestamp=False)
        subsetter = subset.Subsetter(options)
        subsetter.populate(unicodes=unicodes)
        subsetter.subset(font)
        path = into / f"{mode}.ttf"
        font.save(str(path))
        paths[mode] = str(path)
    return paths


_PDF_ESCAPE = re.compile(r"\\(.)", re.S)


def _unescaping(encode_text):
    """Undo pdfme's literal-string escaping before it hex-encodes TrueType text.

    pdfme escapes ``\\``, ``(`` and ``)`` for a literal PDF string, then, for a
    TrueType font, encodes that already-escaped text as glyph ids, so the
    backslashes are drawn: "(BIA)" renders as "\\(BIA\\)". The glyph-id
    encoding escapes its own output, so the first escape only has to be undone.
    """
    def encode(text: str) -> str:
        return encode_text(_PDF_ESCAPE.sub(r"\1", text))
    return encode


def html_to_pdf(markup: str) -> bytes:
    """Render HTML to deterministic PDF bytes.

    Raises :class:`PdfRenderError` on any failure (missing fonts, markup that
    cannot be laid out, empty render). Fails closed: a skipped document names
    its cause in the run report.
    """
    try:
        from pdfme.document import PDFDocument
        from pdfme.fonts import PDFFont
    except ImportError as e:  # pragma: no cover - environment guard
        raise PdfRenderError(f"pdfme is not installed: {e}") from e

    missing = [f for f in _FACES.values() if not (_FONT_DIR / f).exists()]
    if missing:
        raise PdfRenderError(f"unicode font missing: {_FONT_DIR}/{missing[0]}")

    try:
        parser = _TreeBuilder()
        parser.feed(markup)
        parser.close()
        content = _Builder().blocks(parser.root)
    except Exception as e:
        raise PdfRenderError(f"PDF render failed: {type(e).__name__}: {e}") from e
    if not content:
        raise PdfRenderError("the document has no renderable content")

    document = {
        "style": {"f": _FAMILY, "s": 10, "page_size": "a4", "margin": [40, 40],
                  "line_height": 1.25, "margin_bottom": 4},
        "sections": [{"content": content}],
    }
    try:
        with _LOCK, tempfile.TemporaryDirectory(prefix="assurance-pdf-") as tmp:
            faces = _subset_fonts(_used_characters(content), pathlib.Path(tmp))
            PDFFont.registered_fonts.clear()
            PDFFont.loaded_fonts.clear()
            for mode, path in faces.items():
                PDFFont.register(_FAMILY, mode, path)
            doc = PDFDocument(document)
            # Load every face now, before run() embeds them: fontTools stamps
            # the save time into a font by default, which would make every
            # render of the same page differ.
            for mode in faces:
                face = doc.pdf.fonts.get_font(_FAMILY, mode)
                face.font.recalcTimestamp = False
                face.encode_text = _unescaping(face.encode_text)
            doc.run()
            # The trailer ID is random unless set. Derive it from the input,
            # so the same document state produces the same bytes.
            digest = hashlib.sha256(markup.encode("utf-8", "surrogatepass")).hexdigest()[:32]
            ident = b"<" + digest.encode("ascii") + b">"
            doc.pdf.base.trailer["ID"] = [ident, ident]
            buf = io.BytesIO()
            doc.output(buf)
            out = buf.getvalue()
    except PdfRenderError:
        raise
    except Exception as e:
        raise PdfRenderError(f"PDF render failed: {type(e).__name__}: {e}") from e
    if not out.startswith(b"%PDF-"):
        raise PdfRenderError("renderer produced no PDF output")
    return out
