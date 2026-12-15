import pytest

from assurance.core import (
    ALLOWED_EXTENSIONS,
    EVIDENCE_NAME_PATTERN,
    MAX_TITLE_LENGTH,
    ControlRef,
    Document,
    SkipReason,
    sanitize_title,
)


class TestControlRef:
    def test_maps_onto_the_service_shape(self):
        ref = ControlRef("AWS:CIS-Security-Controls", "8.1", "5.1")
        assert ref.as_api() == {
            "framework": "AWS:CIS-Security-Controls",
            "frameworkVersion": "8.1",
            "controlId": "5.1",
        }


class TestSanitizeTitle:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("Information Security Policy-v1", "Information-Security-Policy-v1.html"),
            ("Access Control Policy v2", "Access-Control-Policy-v2.html"),
            ("weird//chars??here", "weird-chars-here.html"),
            ("  leading and trailing  ", "leading-and-trailing.html"),
            ("multiple   spaces", "multiple-spaces.html"),
        ],
    )
    def test_produces_acceptable_titles(self, raw, expected):
        assert sanitize_title(raw, "html") == expected

    def test_every_result_matches_the_service_pattern(self):
        awkward = [
            "...leading dots",
            "-leading dash",
            "_leading underscore",
            "ünïcodé tïtle",
            "100% coverage",
            "a" * 400,
        ]
        for raw in awkward:
            title = sanitize_title(raw, "pdf")
            assert EVIDENCE_NAME_PATTERN.match(title), (raw, title)
            assert len(title) <= MAX_TITLE_LENGTH

    def test_truncates_to_the_title_limit_keeping_the_extension(self):
        title = sanitize_title("x" * 500, "html")
        assert len(title) == MAX_TITLE_LENGTH
        assert title.endswith(".html")

    def test_title_is_stable_for_the_same_input(self):
        # the title derives the evidenceId, so it is the idempotency key
        a = sanitize_title("Information Security Policy-v1", "html")
        b = sanitize_title("Information Security Policy-v1", "html")
        assert a == b

    def test_version_change_changes_the_title(self):
        assert sanitize_title("Policy-v1", "html") != sanitize_title("Policy-v2", "html")

    @pytest.mark.parametrize("ext", ["exe", "zip", "pptx", "one", ""])
    def test_rejects_types_the_service_would_reject(self, ext):
        with pytest.raises(ValueError):
            sanitize_title("something", ext)

    @pytest.mark.parametrize("ext", sorted(ALLOWED_EXTENSIONS))
    def test_accepts_every_allowed_extension(self, ext):
        assert sanitize_title("doc", ext).endswith(f".{ext}")

    def test_unicode_only_title_still_yields_a_valid_name(self):
        assert EVIDENCE_NAME_PATTERN.match(sanitize_title("日本語", "txt"))


class TestDocument:
    def test_content_document_is_accepted(self):
        d = Document(name="a.html", mime="text/html", content=b"<p>hi</p>")
        assert d.accepted

    def test_reference_document_is_accepted(self):
        d = Document(name="a.json", mime="application/json", reference="s3://b/k")
        assert d.accepted

    def test_skip_document_needs_neither(self):
        d = Document(name="a.html", mime="text/html", skip=SkipReason.UNFILLED_TEMPLATE)
        assert not d.accepted

    def test_rejects_both_content_and_reference(self):
        with pytest.raises(ValueError):
            Document(name="a", mime="text/html", content=b"x", reference="s3://b/k")

    def test_rejects_neither_content_nor_reference(self):
        with pytest.raises(ValueError):
            Document(name="a", mime="text/html")

    def test_rejects_a_skip_document_carrying_content(self):
        # a rejection must not smuggle bytes toward the upload path
        with pytest.raises(ValueError):
            Document(name="a", mime="text/html", content=b"x",
                     skip=SkipReason.NO_CONTENT)

    def test_rejects_a_skip_document_carrying_a_reference(self):
        with pytest.raises(ValueError):
            Document(name="a", mime="text/html", reference="s3://b/k",
                     skip=SkipReason.FETCH_FAILED)


class TestSkipReason:
    def test_reasons_are_distinct_customer_facing_phrases(self):
        values = [r.value for r in SkipReason]
        assert len(set(values)) == len(values), "duplicate skip reason text"
        for v in values:
            assert len(v.split()) >= 4, f"too terse to act on: {v!r}"
            assert not v.endswith("."), f"reason is a phrase, not a sentence: {v!r}"

    def test_ambiguous_not_found_names_both_causes(self):
        # 404 from a provider cannot distinguish missing from forbidden, so the
        # message must not send the operator after the wrong fix
        v = SkipReason.NOT_FOUND_OR_NO_ACCESS.value
        assert "not found" in v and "not visible" in v


class TestStableTitles:
    def test_same_key_same_title_across_versions(self):
        from assurance.core import stable_title

        assert stable_title("Policy", "pdf", "gdrive:1") == stable_title("Policy", "pdf", "gdrive:1")

    def test_same_name_different_key_differs(self):
        from assurance.core import stable_title

        assert stable_title("Policy", "pdf", "gdrive:1") != stable_title("Policy", "pdf", "gdrive:2")

    def test_extension_in_the_name_is_not_repeated(self):
        from assurance.core import stable_title

        assert stable_title("Access Control Policy.pdf", "pdf", "k") == \
            stable_title("Access Control Policy", "pdf", "k")
        assert stable_title("a.pdf", "pdf", "k").count(".pdf") == 1

    def test_long_names_keep_the_digest_and_the_limit(self):
        from assurance.core import MAX_TITLE_LENGTH, key_title, stable_title

        title = stable_title("x" * 400, "docx", "k")
        assert len(title) <= MAX_TITLE_LENGTH
        assert key_title(title) == key_title(stable_title("short", "docx", "k"))

    def test_evidence_id_ignores_the_readable_name(self):
        from assurance.core import evidence_id_for, stable_title

        before = stable_title("Policy", "pdf", "gdrive:1")
        after = stable_title("Renamed policy", "pdf", "gdrive:1")
        assert before != after
        assert evidence_id_for(before) == evidence_id_for(after)
        assert evidence_id_for(before).startswith("assurance://doc-")

    def test_title_without_digest_is_its_own_id(self):
        from assurance.core import evidence_id_for, key_title

        assert key_title("notes.txt") == "notes.txt"
        assert evidence_id_for("notes.txt") == "assurance://notes.txt"

    def test_empty_key_is_refused(self):
        from assurance.core import stable_title

        with pytest.raises(ValueError):
            stable_title("Policy", "pdf", "")
