"""CLI error-path tests — offline."""

from assurance.cli import main

ARN = (
    "arn:aws:assurance:us-west-2:111122223333:environment/"
    "1e1a4d3c-0000-4000-8000-abcdefabcdef"
)
BASE = [
    "--environment-arn", ARN, "--project", "p",
    "--framework", "AWS:CIS-Security-Controls", "--framework-version", "8.1",
    "--control-id", "5.1",
]


class TestConfigErrorsExitTwo:
    def test_bad_arn(self, capsys):
        assert main(["--environment-arn", "nope", "--project", "p",
                     "--framework", "f", "--framework-version", "1",
                     "--all-controls"]) == 2
        assert "error:" in capsys.readouterr().err

    def test_no_selection_mode(self, capsys):
        # No control selection and no source links: the run has nothing to do.
        assert main(BASE[:-2]) == 2  # drop --control-id 5.1
        assert "nothing to collect" in capsys.readouterr().err

    def test_a_control_selection_needs_the_framework(self, capsys):
        assert main(["--environment-arn", ARN, "--project", "p", "--all-controls"]) == 2
        assert "--framework" in capsys.readouterr().err

    def test_unknown_connector_id_raised_inside_run(self, tmp_path, capsys):
        # connector construction happens in run(), not parse_args; the handler
        # must cover it so a typo'd id exits 2 instead of a traceback
        f = tmp_path / "c.json"
        f.write_text('{"connectors": {"conflunce": {"site": "https://x"}}}')
        assert main(BASE + ["--connectors", str(f)]) == 2
        assert "conflunce" in capsys.readouterr().err

    def test_non_config_exception_from_run_is_a_clean_error(
        self, tmp_path, capsys, monkeypatch
    ):
        # AWS client construction failures are not ConfigError but must still
        # exit 2 with an error line, not a traceback
        import assurance.cli as cli_mod

        def boom(config):
            raise RuntimeError("UnknownServiceError: assurance")

        monkeypatch.setattr(cli_mod, "run", boom)
        f = tmp_path / "c.json"
        f.write_text(
            '{"connectors": {"confluence": {"site": "https://x.atlassian.net",'
            ' "email": "a@b.c", "token": "env:T"}}}'
        )
        monkeypatch.setenv("T", "x")
        assert main(BASE + ["--connectors", str(f)]) == 2
        err = capsys.readouterr().err
        assert "error:" in err and "UnknownServiceError" in err

    def test_bad_connector_settings_raised_inside_run(self, tmp_path, capsys):
        f = tmp_path / "c.json"
        f.write_text(
            '{"connectors": {"confluence": {"site": "https://x.atlassian.net",'
            ' "email": "a@b.c", "token": "literal-not-a-reference"}}}'
        )
        assert main(BASE + ["--connectors", str(f)]) == 2
        assert "refusing a literal" in capsys.readouterr().err


class TestSourceLinks:
    def _capture(self, monkeypatch):
        import assurance.cli as cli_mod
        from assurance.bridge import RunReport

        captured = {}

        def fake_run(config):
            captured["config"] = config
            return RunReport()

        monkeypatch.setattr(cli_mod, "run", fake_run)
        return captured

    def test_source_flags_run_without_a_selection_or_a_framework(self, monkeypatch):
        captured = self._capture(monkeypatch)
        args = [
            "--environment-arn", ARN, "--project", "p",
            "--source", "https://drive.example/folder",
            "--source", "https://sp.example/sites/x",
        ]
        assert main(args) == 0
        cfg = captured["config"]
        assert cfg.selection is None
        assert cfg.target.has_framework is False
        assert cfg.sources == ("https://drive.example/folder", "https://sp.example/sites/x")

    def test_a_sources_file_is_one_link_per_line(self, tmp_path, monkeypatch):
        captured = self._capture(monkeypatch)
        src = tmp_path / "sources.txt"
        src.write_text("# evidence folders\nhttps://drive.example/folder\n")
        assert main(["--environment-arn", ARN, "--project", "p", "--sources", str(src)]) == 0
        assert captured["config"].sources == ("https://drive.example/folder",)

    def test_a_named_list_with_no_link_yet_is_not_an_error(self, tmp_path, monkeypatch):
        """A list that exists and holds no link is the state of a new
        deployment. The run starts and collects nothing, as in the function."""
        captured = self._capture(monkeypatch)
        src = tmp_path / "sources.txt"
        src.write_text("# no links yet\n")
        assert main(["--environment-arn", ARN, "--project", "p", "--sources", str(src)]) == 0
        assert captured["config"].sources == ()

    def test_the_source_options_add_up(self, tmp_path, monkeypatch):
        import assurance.cli as cli_mod

        captured = self._capture(monkeypatch)
        monkeypatch.setattr(cli_mod, "load_sources_from_ssm",
                            lambda path: ("https://ssm.example/3", "https://flag.example/1"))
        src = tmp_path / "sources.txt"
        src.write_text("https://file.example/2\n")
        args = [
            "--environment-arn", ARN, "--project", "p",
            "--source", "https://flag.example/1",
            "--sources", str(src), "--sources-path", "/p/sources",
        ]
        assert main(args) == 0
        assert captured["config"].sources == (
            "https://flag.example/1", "https://file.example/2", "https://ssm.example/3")

    def test_sources_and_a_selection_run_together(self, monkeypatch):
        captured = self._capture(monkeypatch)
        assert main(BASE + ["--source", "https://drive.example/folder"]) == 0
        cfg = captured["config"]
        assert cfg.selection.control_ids == ("5.1",)
        assert cfg.sources == ("https://drive.example/folder",)

    def test_a_missing_sources_file_exits_two(self, tmp_path, capsys):
        args = ["--environment-arn", ARN, "--project", "p",
                "--sources", str(tmp_path / "nope.txt")]
        assert main(args) == 2
        assert "not found" in capsys.readouterr().err
