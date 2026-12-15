"""The pdfme HTML -> PDF renderer (assurance/connectors/pdf.py).

Text is checked by extracting it back out with pypdf: what the evaluator reads
is the text layer, so that is what these tests assert on.
"""

import builtins
import io
import os
import urllib.request

import pytest
from pypdf import PdfReader

from assurance.connectors import pdf as pdf_mod
from assurance.connectors.pdf import PdfRenderError, html_to_pdf

# The renderer needs the DejaVu fonts. Where ASSURANCE_FONT_DIR is set -- the
# release build always sets it -- missing fonts are a failure, not a skip, so
# these tests cannot silently stop running. A host with neither the variable
# nor the system fonts skips, with the reason shown by `pytest -rs`; the
# release build also fails if any test in this file is skipped.
_FONTS_PRESENT = all((pdf_mod._FONT_DIR / f).exists() for f in pdf_mod._FACES.values())
if not _FONTS_PRESENT and os.environ.get("ASSURANCE_FONT_DIR"):
    pytest.fail(
        f"ASSURANCE_FONT_DIR={os.environ['ASSURANCE_FONT_DIR']} does not hold the four "
        f"DejaVu Sans faces; the PDF renderer tests cannot run", pytrace=False)
pytestmark = pytest.mark.skipif(
    not _FONTS_PRESENT,
    reason=f"DejaVu fonts not installed under {pdf_mod._FONT_DIR}; "
           f"set ASSURANCE_FONT_DIR to run the PDF renderer tests",
)


def text_of(markup: str) -> str:
    pdf = html_to_pdf(markup)
    assert pdf.startswith(b"%PDF-")
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)


def test_same_markup_gives_the_same_bytes():
    markup = "<h1>Policy</h1><p>Approved — 2026-09-30.</p>"
    assert html_to_pdf(markup) == html_to_pdf(markup)


def test_the_bytes_do_not_depend_on_when_the_document_was_rendered():
    """fontTools stamps the save time into an embedded font unless told not to."""
    import time
    markup = "<p>Policy (v2) — approved</p>"
    first = html_to_pdf(markup)
    time.sleep(1.1)
    assert html_to_pdf(markup) == first


def test_spaces_beside_inline_tags_survive():
    t = text_of("<p>It covers the <em>ledger</em> and <code>us-east-1</code> regions.</p>")
    assert "the ledger and us-east-1 regions" in " ".join(t.split())


def test_unicode_outside_latin_1_renders():
    t = text_of("<p>Empty field — rate ≥ 5% · 24×7 · Délia</p>")
    for s in ("—", "≥", "24×7", "Délia"):
        assert s in t


def test_table_cells_and_list_items_reach_the_text_layer():
    t = text_of(
        "<table><tbody><tr><th>Activity</th><th>RTO</th></tr>"
        "<tr><td>Card authorisation</td><td>15 minutes</td></tr></tbody></table>"
        "<ol><li>Declare the event</li><li>Fail over<ul><li>check health</li></ul></li></ol>"
    )
    for s in ("Activity", "RTO", "Card authorisation", "15 minutes", "Declare the event", "check health"):
        assert s in t


def test_ragged_table_rows_are_padded_with_independent_cells():
    """A short row is padded to the widest row, one new cell per gap."""
    from assurance.connectors.pdf import _Builder, _TreeBuilder
    parser = _TreeBuilder()
    parser.feed("<table><tr><td>a</td><td>b</td><td>c</td><td>d</td></tr>"
                "<tr><td>only</td></tr></table>")
    rows = _Builder().blocks(parser.root)[0]["table"]
    padding = rows[1][1:]
    assert len(padding) == 3
    assert len({id(cell) for cell in padding}) == 3
    t = text_of("<table><tr><td>a</td><td>b</td><td>c</td><td>d</td></tr>"
                "<tr><td>only</td></tr></table>")
    assert "only" in t and "d" in t


def _blocks_of(markup: str) -> list:
    from assurance.connectors.pdf import _Builder, _TreeBuilder
    parser = _TreeBuilder()
    parser.feed(markup)
    return _Builder().blocks(parser.root)


def _paragraph_styles(blocks: list) -> list:
    """Style of every paragraph, depth first through content boxes."""
    out = []
    for b in blocks:
        if "content" in b:
            out += _paragraph_styles(b["content"])
        elif "." in b:
            out.append(b.get("style", {}))
    return out


def test_blockquote_style_reaches_paragraphs_inside_it():
    styles = _paragraph_styles(_blocks_of("<blockquote><p>quoted</p><ul><li>item</li></ul></blockquote>"))
    assert styles and all(st.get("c") == 0.3 for st in styles), styles


def test_dt_bold_reaches_a_paragraph_inside_it():
    styles = _paragraph_styles(_blocks_of("<dl><dt><p>term</p></dt><dd>definition</dd></dl>"))
    assert styles[0].get("b") is True and not styles[1].get("b"), styles


def test_an_empty_list_item_does_not_consume_a_number():
    styles = _paragraph_styles(_blocks_of("<ol><li>one</li><li> </li><li>two</li></ol>"))
    assert [st.get("list_text") for st in styles] == ["1. ", "2. "], styles


def test_script_and_style_content_is_not_document_text():
    t = text_of("<style>p{color:red}</style><script>alert('x')</script><p>visible</p>")
    assert "visible" in t and "alert" not in t and "color" not in t


def test_images_are_never_loaded(monkeypatch):
    """<img src> is page-controlled. Rendering must not open or fetch it."""
    opened = []
    real_open = builtins.open

    def spy_open(file, *a, **kw):
        if "secret-host-file" in str(file):
            opened.append(file)
        return real_open(file, *a, **kw)

    def no_fetch(*a, **kw):
        raise AssertionError(f"renderer fetched a URL: {a!r}")

    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(urllib.request, "urlopen", no_fetch)
    t = text_of(
        '<p><img src="/etc/secret-host-file" alt="Topology" /></p>'
        '<p><img src="http://169.254.169.254/latest/meta-data/" /></p><p>after</p>'
    )
    assert opened == []
    assert "[Image: Topology]" in t and "[Image]" in t and "after" in t


def test_a_table_cell_taller_than_a_page_still_renders_all_of_it():
    tall = "<br/>".join(f"line {i}" for i in range(400))
    t = text_of(f"<table><tr><td>{tall}</td><td>side</td></tr></table>")
    assert "line 0" in t and "line 399" in t and "side" in t


def test_parentheses_and_backslashes_are_not_drawn_escaped():
    """pdfme escapes for literal strings, then hex-encodes TrueType text."""
    t = text_of(r"<p>(BIA) and C:\temp and \(x\)</p>")
    assert r"(BIA) and C:\temp and \(x\)" in t


def test_characters_outside_the_bmp_become_replacement_characters():
    """pdfme cannot map them in ToUnicode; the text layer must stay valid."""
    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        t = text_of("<p>ship it 😀 today</p>")
    assert "ship it \ufffd today" in t
    assert not [w for w in caught if "hex" in str(w.message).lower()]


def test_fonts_are_subset_to_the_document():
    """pdfme embeds a whole TrueType font; the renderer subsets it first."""
    assert len(html_to_pdf("<p>short</p>")) < 60_000


def test_a_second_document_in_the_same_process_renders():
    """pdfme keeps fonts in class state; each document must start clean."""
    first = html_to_pdf("<p>first <b>bold</b> <i>italic</i></p>")
    second = html_to_pdf("<p>second <b>bold</b></p>")
    assert first.startswith(b"%PDF-") and second.startswith(b"%PDF-")
    assert html_to_pdf("<p>first <b>bold</b> <i>italic</i></p>") == first


def test_concurrent_renders_do_not_interfere():
    from concurrent.futures import ThreadPoolExecutor
    docs = [f"<p>document {i} <b>{i}</b></p>" for i in range(8)]
    expected = [html_to_pdf(d) for d in docs]
    with ThreadPoolExecutor(4) as ex:
        assert list(ex.map(html_to_pdf, docs)) == expected


def test_unclosed_and_stray_tags_do_not_break_rendering():
    t = text_of("<div><p>one<p>two</div></span><li>three")
    for s in ("one", "two", "three"):
        assert s in t


def test_missing_font_is_a_render_error(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf_mod, "_FONT_DIR", tmp_path)
    with pytest.raises(PdfRenderError, match="unicode font missing"):
        html_to_pdf("<p>x</p>")


def test_markup_with_no_content_is_a_render_error():
    with pytest.raises(PdfRenderError, match="no renderable content"):
        html_to_pdf("<div>   </div><script>x</script>")


def test_atlassian_still_exports_the_renderer():
    from assurance.connectors import atlassian
    assert atlassian.html_to_pdf is html_to_pdf
    assert atlassian.PdfRenderError is PdfRenderError
