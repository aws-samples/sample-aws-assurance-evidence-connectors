"""Confluence connector tests.

Offline tests cover link recognition and the gates. Live tests run only when
CONFLUENCE_* is configured, so they can point at any site and fixture pages.
"""

import os
import re

import pytest

from assurance.config import ConfigError
from assurance.connectors import build
from assurance.connectors.confluence import (
    ConfluenceConnector,
    ConfluenceSettings,
    placeholder_ratio,
    stable_html,
    text_of,
)
from assurance.core import Probe, SkipReason

SITE = "https://example.atlassian.net"


def _connector(**overrides) -> ConfluenceConnector:
    return ConfluenceConnector(
        ConfluenceSettings(site=SITE, email="a@b.c", token="tok", **overrides)
    )


class TestTextOf:
    def test_strips_tags_and_collapses_whitespace(self):
        assert text_of("<p>hello   <b>world</b></p>\n\n<p>again</p>") == "hello world again"

    def test_unescapes_entities(self):
        assert text_of("<p>a &amp; b &#183; c</p>") == "a & b · c"

    def test_empty_markup_is_empty(self):
        assert text_of("<p></p><div>  </div>") == ""


class TestPlaceholderRatio:
    def test_authored_page_scores_zero(self):
        assert placeholder_ratio("<p>Real authored policy content here.</p>") == 0.0

    def test_unfilled_template_scores_high(self):
        storage = (
            "<h2>Objective</h2>"
            "<ac:placeholder>Summarize the objective in 1-2 sentences</ac:placeholder>"
            "<h2>Scope</h2>"
            "<ac:placeholder>Add your project's core requirements</ac:placeholder>"
        )
        assert placeholder_ratio(storage) > 0.5

    def test_empty_storage_is_zero_not_a_crash(self):
        assert placeholder_ratio("") == 0.0

    def test_partially_filled_page_scores_between(self):
        storage = (
            "<p>" + "authored sentence. " * 20 + "</p>"
            "<ac:placeholder>Type // to add a date</ac:placeholder>"
        )
        assert 0.0 < placeholder_ratio(storage) < 0.30


class TestStableHtml:
    def test_normalises_expand_macro_render_nonces(self):
        # observed live: same page version, two fetches, different expander ids
        a = '<div id="expander-2142243852" class="x"><div id="expander-control-2142243852">'
        b = '<div id="expander-1240306227" class="x"><div id="expander-control-1240306227">'
        assert stable_html(a) == stable_html(b)

    def test_leaves_real_content_alone(self):
        body = '<p>Approved: 01 Aug 2026. Ticket expander-policy is unrelated.</p>'
        assert stable_html(body) == body


class TestMatches:
    @pytest.mark.parametrize(
        "url",
        [
            f"{SITE}/wiki/spaces/KEY/pages/12345/Title",
            f"{SITE}/wiki/pages/viewpage.action?pageId=12345",
            f"{SITE}/x/AbCdEf",
            f"{SITE}/display/KEY/Title",
        ],
    )
    def test_recognises_wiki_links(self, url):
        assert _connector().matches(url)

    @pytest.mark.parametrize(
        "url",
        [
            "https://other.atlassian.net/wiki/spaces/KEY/pages/1/T",  # another site
            f"{SITE}/browse/PROJ-1",  # jira on the same host
            f"{SITE}/",  # site root
            "s3://bucket/key",  # not even http
            "https://sharepoint.com/sites/x/doc.docx",
            "",
        ],
    )
    def test_rejects_everything_else(self, url):
        assert not _connector().matches(url)

    def test_host_comparison_is_case_insensitive(self):
        assert _connector().matches("https://EXAMPLE.atlassian.net/wiki/pages/1")


class TestPageIdExtraction:
    @pytest.mark.parametrize(
        "url,expected",
        [
            (f"{SITE}/wiki/spaces/KEY/pages/100003/Project+plan", "100003"),
            (f"{SITE}/wiki/spaces/~example/pages/100001/Info+Sec", "100001"),
            (f"{SITE}/wiki/pages/viewpage.action?pageId=100002", "100002"),
            (f"{SITE}/wiki/spaces/KEY/pages/12345/T?focusedCommentId=99", "12345"),
        ],
    )
    def test_extracts_from_supported_shapes(self, url, expected):
        assert _connector()._page_id(url) == expected

    def test_unsupported_shape_yields_none(self):
        assert _connector()._page_id(f"{SITE}/display/KEY/Some+Title") is None

    def test_unsupported_link_becomes_a_skip_not_an_exception(self):
        docs = list(_connector().fetch(f"{SITE}/display/KEY/Some+Title"))
        assert [d.skip for d in docs] == [SkipReason.UNSUPPORTED_LINK]


class TestPagination:
    """Confluence v2 list endpoints page at 25 by default via _links.next."""

    def _connector_with_pages(self, pages_by_path):
        c = _connector(include_attachments=True)
        calls = []

        def fake_api(path):
            calls.append(path)
            return pages_by_path[path]

        c._api = fake_api
        c._calls = calls
        return c

    def test_descendants_follow_the_cursor(self):
        c = self._connector_with_pages({
            "/wiki/api/v2/pages/1/descendants": {
                "results": [{"id": "2"}, {"id": "3"}],
                "_links": {"next": "/wiki/api/v2/pages/1/descendants?cursor=abc"},
            },
            "/wiki/api/v2/pages/1/descendants?cursor=abc": {
                "results": [{"id": "4"}],
            },
        })
        assert c._descendants("1") == ["2", "3", "4"]

    def test_attachment_listing_follows_the_cursor(self):
        pdf = {"id": "10", "title": "a.pdf", "mediaType": "application/pdf",
               "fileSize": 5, "downloadLink": "/download/a"}
        pdf2 = {"id": "11", "title": "b.pdf", "mediaType": "application/pdf",
                "fileSize": 5, "downloadLink": "/download/b"}
        c = self._connector_with_pages({
            "/wiki/api/v2/pages/1/attachments": {
                "results": [pdf],
                "_links": {"next": "/wiki/api/v2/pages/1/attachments?cursor=x"},
            },
            "/wiki/api/v2/pages/1/attachments?cursor=x": {"results": [pdf2]},
        })
        c._http = type("H", (), {"get_bytes": staticmethod(
            lambda u, accept="*/*", max_bytes=None: b"%PDF-x")})()
        docs = list(c._attachments("1", "T", {"source_url": "u"}))
        assert [re.fullmatch(r"([ab])-[0-9a-f]{8}\.pdf", d.name).group(1)
                for d in sorted(docs, key=lambda d: d.legacy_name)] == ["a", "b"]
        assert sorted(d.legacy_name for d in docs) == ["a.pdf", "b.pdf"]


    def test_descendant_listing_failure_is_a_visible_skip(self):
        c = _connector(include_attachments=False)

        def fake_api(path):
            if "descendants" in path:
                raise RuntimeError("500")
            return TestTemplateGateFailsClosed.EXPORT if "export_view" in path else {
                "body": {"storage": {"value": "<p>real authored content</p>"}}
            }

        c._api = fake_api
        docs = list(c.fetch(f"{SITE}/wiki/spaces/K/pages/1/T"))
        # the root page still processes, but the unknown subtree is auditable
        skips = [d for d in docs if d.skip is SkipReason.FETCH_FAILED]
        accepted = [d for d in docs if d.accepted]
        assert len(skips) == 1 and "descendants" in skips[0].name
        assert len(accepted) == 1

    def test_private_subtree_names_the_access_cause(self):
        from assurance.connectors.atlassian import NotVisible

        c = _connector(include_attachments=False)

        def fake_api(path):
            if "descendants" in path:
                raise NotVisible(path)
            return TestTemplateGateFailsClosed.EXPORT if "export_view" in path else {
                "body": {"storage": {"value": "<p>real authored content</p>"}}
            }

        c._api = fake_api
        docs = list(c.fetch(f"{SITE}/wiki/spaces/K/pages/1/T"))
        skips = [d for d in docs if d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS]
        assert len(skips) == 1 and "descendants" in skips[0].name

    def test_attachment_listing_failure_is_a_visible_skip(self):
        c = _connector(include_descendants=False)

        def fake_api(path):
            if "attachments" in path:
                raise RuntimeError("500")
            return TestTemplateGateFailsClosed.EXPORT if "export_view" in path else {
                "body": {"storage": {"value": "<p>real authored content</p>"}}
            }

        c._api = fake_api
        docs = list(c.fetch(f"{SITE}/wiki/spaces/K/pages/1/T"))
        skips = [d for d in docs if d.skip is SkipReason.FETCH_FAILED]
        assert len(skips) == 1 and "attachments" in skips[0].name


class TestTinyLinkClassification:
    """Tiny-link failures must name their real cause, not 'unrecognised link'."""

    def _fetch_with_redirect(self, behaviour):
        c = _connector(include_descendants=False, include_attachments=False)
        c._http = type("H", (), {"redirect_location": staticmethod(behaviour)})()
        return list(c.fetch(f"{SITE}/x/AbCdEf"))

    def test_private_tiny_link_is_not_found_or_no_access(self):
        from assurance.connectors.atlassian import NotVisible

        def raise_not_visible(url):
            raise NotVisible(url)

        docs = self._fetch_with_redirect(raise_not_visible)
        assert [d.skip for d in docs] == [SkipReason.NOT_FOUND_OR_NO_ACCESS]

    def test_transient_failure_is_fetch_failed(self):
        import urllib.error

        def raise_urlerror(url):
            raise urllib.error.URLError("dns blip")

        docs = self._fetch_with_redirect(raise_urlerror)
        assert [d.skip for d in docs] == [SkipReason.FETCH_FAILED]

    def test_resolvable_but_pageless_location_is_unsupported(self):
        docs = self._fetch_with_redirect(lambda url: "/wiki/spaces/K/overview")
        assert [d.skip for d in docs] == [SkipReason.UNSUPPORTED_LINK]


class TestTreeCap:
    def test_truncated_tree_is_auditable_not_silent(self):
        c = _connector(include_attachments=False, max_pages_per_link=2)

        def fake_api(path):
            if "descendants" in path:
                return {"results": [{"id": "2"}, {"id": "3"}, {"id": "4"}]}
            if "export_view" in path:
                return TestTemplateGateFailsClosed.EXPORT
            return {"body": {"storage": {"value": "<p>real authored content</p>"}}}

        c._api = fake_api
        docs = list(c.fetch(f"{SITE}/wiki/spaces/K/pages/1/T"))
        truncation = [d for d in docs if d.skip is SkipReason.TOO_LARGE]
        assert len(truncation) == 1 and "tree-truncated-2" in truncation[0].name
        assert sum(1 for d in docs if d.accepted) == 2  # the cap still binds


    def test_oversized_page_body_is_a_too_large_skip(self):
        from assurance.connectors.atlassian import ResponseTooLarge

        c = _connector(include_attachments=False, include_descendants=False)

        def fake_api(path):
            raise ResponseTooLarge(path)

        c._api = fake_api
        docs = list(c.fetch(f"{SITE}/wiki/spaces/K/pages/1/T"))
        assert [d.skip for d in docs] == [SkipReason.TOO_LARGE]


class TestTemplateGateFailsClosed:
    """The gate needs a second (storage) fetch; if that fails, template-ness
    is unknown and the page must be rejected, not uploaded as authored."""

    EXPORT = {
        "title": "Policy",
        "spaceId": "1",
        "version": {"number": 1, "authorId": "a"},
        "body": {"export_view": {"value": "<p>real authored content</p>"}},
    }

    def _connector_with_flaky_storage(self):
        c = _connector(include_attachments=False)

        def fake_api(path):
            if "export_view" in path:
                return self.EXPORT
            raise RuntimeError("429 on the storage fetch")

        c._api = fake_api
        return c

    def test_storage_fetch_failure_rejects_the_page(self):
        docs = list(self._connector_with_flaky_storage()._documents_for_page("1", "u"))
        assert [d.skip for d in docs] == [SkipReason.FETCH_FAILED]
        assert docs[0].content is None

    def test_healthy_storage_fetch_still_accepts(self):
        c = _connector(include_attachments=False)
        c._api = lambda path: (
            self.EXPORT if "export_view" in path
            else {"body": {"storage": {"value": "<p>real authored content</p>"}}}
        )
        docs = list(c._documents_for_page("1", "u"))
        assert len(docs) == 1 and docs[0].accepted


class TestFromConfig:
    def test_builds_from_minimal_config(self, monkeypatch):
        monkeypatch.setenv("CF_TOKEN", "secret")
        c = ConfluenceConnector.from_config(
            {"site": SITE, "email": "a@b.c", "token": "env:CF_TOKEN"}
        )
        assert c.s.host == "example.atlassian.net"

    @pytest.mark.parametrize("missing", ["site", "email", "token"])
    def test_missing_required_setting_is_an_error(self, monkeypatch, missing):
        monkeypatch.setenv("CF_TOKEN", "secret")
        cfg = {"site": SITE, "email": "a@b.c", "token": "env:CF_TOKEN"}
        del cfg[missing]
        with pytest.raises(ConfigError):
            ConfluenceConnector.from_config(cfg)

    def test_literal_token_is_refused(self):
        with pytest.raises(ConfigError):
            ConfluenceConnector.from_config(
                {"site": SITE, "email": "a@b.c", "token": "ATATT-actual-token"}
            )

    def test_http_site_is_refused(self, monkeypatch):
        monkeypatch.setenv("CF_TOKEN", "secret")
        with pytest.raises(ConfigError):
            ConfluenceConnector.from_config(
                {"site": "http://example.atlassian.net", "email": "a@b.c",
                 "token": "env:CF_TOKEN"}
            )

    def test_typo_in_a_setting_is_reported(self, monkeypatch):
        monkeypatch.setenv("CF_TOKEN", "secret")
        with pytest.raises(ConfigError) as e:
            ConfluenceConnector.from_config(
                {"site": SITE, "email": "a@b.c", "token": "env:CF_TOKEN",
                 "include_descendent": True}
            )
        assert "include_descendent" in str(e.value)


class TestPageDocumentName:
    def test_version_survives_a_very_long_page_title(self):
        # sanitize_title truncates from the stem's end, so the title must be
        # bounded to keep "-v{n}" and distinct ids per version
        long_title = "x" * 500
        v1 = ConfluenceConnector._page_document_name(long_title, 1)
        v2 = ConfluenceConnector._page_document_name(long_title, 2)
        assert v1 != v2
        assert v1.endswith("-v1.pdf") and v2.endswith("-v2.pdf")

    def test_normal_title_is_unchanged(self):
        got = ConfluenceConnector._page_document_name("Information Security Policy", 3)
        assert got == "Information-Security-Policy-v3.pdf"


def _page(title="Policy", version=1, page_id="1"):
    return {
        "id": page_id, "title": title, "spaceId": "1",
        "version": {"number": version, "authorId": "a"},
        "body": {"export_view": {"value": "<p>real authored content</p>"}},
    }


def _single_page_connector(monkeypatch, pages, **overrides):
    """A connector over canned pages (id -> page JSON). Rendering is faked
    and counted, so a test can tell whether a page was rendered."""
    renders = []

    def fake_pdf(markup):
        renders.append(markup)
        return b"%PDF-fake"

    monkeypatch.setattr("assurance.connectors.confluence.html_to_pdf", fake_pdf)
    settings = {"include_descendants": False, "include_attachments": False, **overrides}
    c = _connector(**settings)
    calls = []

    def fake_api(path):
        calls.append(path)
        pid = re.search(r"/pages/(\d+)", path).group(1)
        if "body-format=storage" in path:
            return {"body": {"storage": {"value": "<p>real authored content</p>"}}}
        if "export_view" in path:
            return pages[pid]
        page = dict(pages[pid])
        page.pop("body")  # a read without body-format carries no body
        return page

    c._api = fake_api
    c._calls = calls
    c._renders = renders
    return c


def _accepted_page(c, page_id="1"):
    docs = [d for d in c._documents_for_page(page_id, "u") if d.accepted]
    assert len(docs) == 1
    return docs[0]


class TestStableIdentity:
    """The title is the evidence id, so a page edit must not change it. The
    marker carries the version instead."""

    def test_page_title_ends_with_a_digest_of_the_page_id(self, monkeypatch):
        d = _accepted_page(_single_page_connector(monkeypatch, {"1": _page()}))
        assert re.fullmatch(r"Policy-[0-9a-f]{8}\.pdf", d.name), d.name
        assert d.key == "confluence:example.atlassian.net:page:1"

    def test_two_versions_keep_one_name_and_differ_in_marker(self, monkeypatch):
        v1 = _accepted_page(_single_page_connector(monkeypatch, {"1": _page(version=1)}))
        v2 = _accepted_page(_single_page_connector(monkeypatch, {"1": _page(version=2)}))
        assert v1.name == v2.name
        assert (v1.marker, v2.marker) == ("1", "2")

    def test_two_pages_with_the_same_title_get_different_names(self, monkeypatch):
        c = _single_page_connector(
            monkeypatch, {"1": _page(page_id="1"), "2": _page(page_id="2")})
        assert _accepted_page(c, "1").name != _accepted_page(c, "2").name

    def test_legacy_name_is_the_version_suffixed_title(self, monkeypatch):
        d = _accepted_page(_single_page_connector(
            monkeypatch, {"1": _page("Information Security Policy", 3)}))
        assert d.legacy_name == ConfluenceConnector._page_document_name(
            "Information Security Policy", 3)
        assert d.legacy_name == "Information-Security-Policy-v3.pdf"

    def test_a_long_title_keeps_its_digest_within_the_limit(self, monkeypatch):
        d = _accepted_page(_single_page_connector(monkeypatch, {"1": _page("x" * 500)}))
        assert len(d.name) <= 255 and re.search(r"-[0-9a-f]{8}\.pdf$", d.name)

    def _attachments(self, *atts):
        c = _connector()
        c._api = lambda path: {"results": list(atts)}
        c._http = type("H", (), {"get_bytes": staticmethod(
            lambda u, accept="*/*", max_bytes=None: b"%PDF-x")})()
        return list(c._attachments("1", "T", {"source_url": "u"}))

    @staticmethod
    def _att(att_id="10", version=1, title="Evidence.pdf"):
        return {"id": att_id, "title": title, "mediaType": "application/pdf",
                "fileSize": 5, "downloadLink": f"/download/{att_id}",
                "version": {"number": version}}

    def test_attachment_carries_key_marker_and_legacy_name(self):
        [d] = self._attachments(self._att(version=4))
        assert re.fullmatch(r"Evidence-[0-9a-f]{8}\.pdf", d.name), d.name
        assert d.key == "confluence:example.atlassian.net:attachment:10"
        assert d.marker == "4"
        assert d.legacy_name == "Evidence.pdf"

    def test_two_attachment_versions_keep_one_name(self):
        [v1] = self._attachments(self._att(version=1))
        [v2] = self._attachments(self._att(version=2))
        assert v1.name == v2.name and v1.marker != v2.marker

    def test_two_attachments_with_the_same_filename_get_different_names(self):
        a, b = self._attachments(self._att("10"), self._att("11"))
        assert a.name != b.name

    def test_only_the_last_extension_is_dropped_from_the_stem(self):
        [d] = self._attachments(self._att(title="Evidence.v2.pdf"))
        assert re.fullmatch(r"Evidence\.v2-[0-9a-f]{8}\.pdf", d.name), d.name

    def test_a_name_that_is_only_an_extension_still_gets_a_valid_title(self):
        [d] = self._attachments(self._att(title=".pdf"))
        assert d.accepted and re.fullmatch(r"doc-[0-9a-f]{8}\.pdf", d.name), d.name

    def test_a_rejected_attachment_keeps_its_name(self):
        [d] = self._attachments(self._att(title="deck.pptx"))
        assert d.skip is SkipReason.DISALLOWED_TYPE
        assert d.name == "deck.txt" and d.key is None


class TestProbe:
    URL = f"{SITE}/wiki/spaces/K/pages/1/T"

    def test_probe_matches_fetch_without_the_body_or_a_render(self, monkeypatch):
        c = _single_page_connector(monkeypatch, {"1": _page(version=7)})
        got = c.probe(self.URL)
        assert c._renders == []
        assert c._calls == ["/wiki/api/v2/pages/1?include-version=true"]
        assert not any("body-format" in p for p in c._calls)
        d = [d for d in c.fetch(self.URL) if d.accepted][0]
        assert got == [Probe(title=d.name, marker=d.marker, legacy=d.legacy_name)]
        assert got[0].marker == "7"

    def test_probe_with_empty_listings_still_answers(self, monkeypatch):
        c = _single_page_connector(
            monkeypatch, {"1": _page()},
            include_descendants=True, include_attachments=True)
        inner = c._api

        def api(path):
            if "descendants" in path or "attachments" in path:
                c._calls.append(path)
                return {"results": []}
            return inner(path)

        c._api = api
        got = c.probe(self.URL)
        assert got and got[0].marker == "1"
        assert c._renders == []

    @pytest.mark.parametrize("listing", ["descendants", "attachments"])
    def test_a_link_yielding_more_than_the_page_is_not_probed(self, monkeypatch, listing):
        c = _single_page_connector(
            monkeypatch, {"1": _page()},
            include_descendants=True, include_attachments=True)
        inner = c._api
        c._api = lambda path: ({"results": [{"id": "2"}]} if listing in path
                               else {"results": []} if "/pages/1/" in path
                               else inner(path))
        assert c.probe(self.URL) is None

    def test_a_malformed_listing_is_not_read_as_empty(self, monkeypatch):
        c = _single_page_connector(monkeypatch, {"1": _page()}, include_descendants=True)
        inner = c._api
        c._api = lambda path: {"oops": 1} if "descendants" in path else inner(path)
        assert c.probe(self.URL) is None

    def test_a_page_without_a_version_number_is_not_probed(self, monkeypatch):
        page = _page()
        page["version"] = {}
        assert _single_page_connector(monkeypatch, {"1": page}).probe(self.URL) is None

    def test_an_unsupported_link_is_not_probed(self):
        assert _connector().probe(f"{SITE}/display/KEY/Some+Title") is None

    @pytest.mark.parametrize("exc_name", ["NotVisible", "ResponseTooLarge", "RuntimeError"])
    def test_probe_never_raises_on_an_api_error(self, exc_name):
        from assurance.connectors import atlassian

        exc = getattr(atlassian, exc_name, None) or RuntimeError
        c = _connector()

        def boom(path):
            raise exc(path)

        c._api = boom
        assert c.probe(self.URL) is None

    def test_probe_never_raises_on_a_tiny_link_failure(self):
        import urllib.error

        c = _connector()

        def raise_urlerror(url):
            raise urllib.error.URLError("dns blip")

        c._http = type("H", (), {"redirect_location": staticmethod(raise_urlerror)})()
        assert c.probe(f"{SITE}/x/AbCdEf") is None


class TestRegistry:
    def test_unknown_connector_id_is_an_error(self):
        with pytest.raises(ConfigError) as e:
            build({"conflunce": {}})
        assert "conflunce" in str(e.value)

    def test_builds_only_configured_connectors(self, monkeypatch):
        monkeypatch.setenv("CF_TOKEN", "secret")
        got = build(
            {"confluence": {"site": SITE, "email": "a@b.c", "token": "env:CF_TOKEN"}}
        )
        assert [c.id for c in got] == ["confluence"]


# --------------------------------------------------------------------------
# Live tests — configure CONFLUENCE_* to run these against your own site.
# --------------------------------------------------------------------------

LIVE_VARS = ("CONFLUENCE_SITE", "CONFLUENCE_EMAIL", "CONFLUENCE_TOKEN",
             "CONFLUENCE_TEST_PAGE_ID")
live = pytest.mark.skipif(
    not all(os.environ.get(v) for v in LIVE_VARS),
    reason=f"set {', '.join(LIVE_VARS)} to run live Confluence tests",
)


@pytest.fixture
def live_connector():
    return ConfluenceConnector.from_config(
        {
            "site": os.environ["CONFLUENCE_SITE"],
            "email": os.environ["CONFLUENCE_EMAIL"],
            "token": "env:CONFLUENCE_TOKEN",
            "include_descendants": False,
        }
    )


def _page_url(page_id: str) -> str:
    return f"{os.environ['CONFLUENCE_SITE']}/wiki/pages/viewpage.action?pageId={page_id}"


@live
class TestLiveFetch:
    def test_authored_page_becomes_an_accepted_html_document(self, live_connector):
        docs = list(live_connector.fetch(_page_url(os.environ["CONFLUENCE_TEST_PAGE_ID"])))
        pages = [d for d in docs if d.accepted and "version" in d.provenance]
        assert pages, [(d.name, d.skip) for d in docs]
        d = pages[0]
        assert d.content and len(d.content) > 100
        assert d.name.endswith(".pdf")
        assert d.provenance["page_id"] == os.environ["CONFLUENCE_TEST_PAGE_ID"]
        assert d.provenance["version"] >= 1
        assert d.provenance["placeholder_ratio"] == 0.0

    def test_provenance_carries_what_an_auditor_needs(self, live_connector):
        d = next(
            d for d in live_connector.fetch(
                _page_url(os.environ["CONFLUENCE_TEST_PAGE_ID"])
            ) if d.accepted and "version" in d.provenance
        )
        for key in ("connector", "site", "page_id", "page_title", "version",
                    "source_url", "retrieved_at", "last_modified_by"):
            assert d.provenance.get(key) is not None, key

    def test_marker_carries_the_version_and_the_title_is_stable(self, live_connector):
        url = _page_url(os.environ["CONFLUENCE_TEST_PAGE_ID"])
        docs = [d for d in live_connector.fetch(url) if d.accepted and "version" in d.provenance]
        assert docs
        d = docs[0]
        # the marker is the version the API reported, so a page edit uploads
        # a new version of the same evidence item; the old title is kept as
        # legacy_name
        assert d.marker == str(d.provenance["version"])
        assert d.legacy_name.endswith(f"-v{d.provenance['version']}.pdf")
        assert live_connector.probe(url) in (None, [Probe(d.name, d.marker)])
        again = [x.name for x in live_connector.fetch(url) if x.accepted]
        assert d.name in again

    def test_missing_page_is_a_skip_naming_both_causes(self, live_connector):
        docs = list(live_connector.fetch(_page_url("999999999")))
        assert [d.skip for d in docs] == [SkipReason.NOT_FOUND_OR_NO_ACCESS]

    @pytest.mark.skipif(
        not os.environ.get("CONFLUENCE_TEST_TEMPLATE_PAGE_ID"),
        reason="set CONFLUENCE_TEST_TEMPLATE_PAGE_ID to test the template gate",
    )
    def test_unfilled_template_is_rejected(self, live_connector):
        docs = list(
            live_connector.fetch(
                _page_url(os.environ["CONFLUENCE_TEST_TEMPLATE_PAGE_ID"])
            )
        )
        page_docs = [d for d in docs if "placeholder_ratio" in d.provenance or "version" in d.provenance]
        assert [d.skip for d in page_docs] == [SkipReason.UNFILLED_TEMPLATE]
        assert page_docs[0].provenance["placeholder_ratio"] >= 0.30

    @pytest.mark.skipif(
        not os.environ.get("CONFLUENCE_TEST_ATTACHMENT_PAGE_ID"),
        reason="set CONFLUENCE_TEST_ATTACHMENT_PAGE_ID to test attachments",
    )
    def test_attachment_is_fetched_with_its_own_mime(self, live_connector):
        docs = list(
            live_connector.fetch(
                _page_url(os.environ["CONFLUENCE_TEST_ATTACHMENT_PAGE_ID"])
            )
        )
        pdfs = [d for d in docs
                if d.accepted and "attachment_of_page_id" in d.provenance
                and d.mime == "application/pdf"]
        assert pdfs, [(d.name, d.mime, d.skip) for d in docs]
        assert pdfs[0].content.startswith(b"%PDF-")
        assert pdfs[0].provenance["attachment_of_page_id"]

    def test_tree_fan_out_yields_every_descendant(self):
        c = ConfluenceConnector.from_config(
            {
                "site": os.environ["CONFLUENCE_SITE"],
                "email": os.environ["CONFLUENCE_EMAIL"],
                "token": "env:CONFLUENCE_TOKEN",
                "include_descendants": True,
            }
        )
        docs = list(c.fetch(_page_url(os.environ["CONFLUENCE_TEST_PAGE_ID"])))
        page_ids = {d.provenance.get("page_id") for d in docs if d.provenance.get("page_id")}
        assert len(page_ids) > 1, f"expected a tree, got {page_ids}"
