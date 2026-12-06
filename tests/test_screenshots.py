"""Unit tests for the docs screenshot runner (dev/screenshots.py).

Covers manifest parsing and validation, shot selection, the dev-login URL,
padded element clips, and the CLI paths that need no browser. Also checks
that the checked-in manifest parses. Capturing itself drives a real browser
against the dev stack and is exercised by ``make screenshots``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load():
    name = "dev_screenshots"
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "dev" / "screenshots.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


shots_mod = _load()
ManifestError = shots_mod.ManifestError


def _shot(**fields):
    return {"name": "admin-users", "path": "/users", "user": "admin@example.com", **fields}


def _parse(*shots, defaults=None):
    data = {"shot": list(shots)}
    if defaults is not None:
        data["defaults"] = defaults
    return shots_mod.parse_manifest(data)


class TestParseManifest:
    def test_minimal_shot_gets_defaults(self):
        (shot,) = _parse(_shot())
        assert shot.name == "admin-users"
        assert shot.path == "/users"
        assert shot.user == "admin@example.com"
        assert shot.tenant == "meridian-health"
        assert shot.steps == ()
        assert shot.element is None
        assert shot.padding == shots_mod.DEFAULT_PADDING
        assert shot.full_page is False
        assert shot.mask == ()
        assert shot.viewport == {"width": 1280, "height": 800}
        assert shot.base_url == "https://meridian-health.weftid.localhost"

    def test_defaults_table_applies(self):
        (shot,) = _parse(
            {"name": "a", "path": "/"},
            defaults={
                "tenant": "acme",
                "user": "root@acme.example",
                "viewport": {"width": 1024, "height": 640},
            },
        )
        assert shot.tenant == "acme"
        assert shot.user == "root@acme.example"
        assert shot.viewport == {"width": 1024, "height": 640}

    def test_shot_overrides_defaults(self):
        (shot,) = _parse(
            _shot(tenant="other", user="me@other.example"),
            defaults={"tenant": "acme", "user": "root@acme.example"},
        )
        assert shot.tenant == "other"
        assert shot.user == "me@other.example"

    def test_anonymous_shot_has_no_user(self):
        (shot,) = _parse(
            {"name": "login", "path": "/login", "anonymous": True},
            defaults={"user": "root@acme.example"},
        )
        assert shot.user is None

    def test_all_step_kinds(self):
        steps = [
            {"click": "text=Save"},
            {"fill": ["#q", "jane"]},
            {"select": ["#role", "admin"]},
            {"check": "#on"},
            {"press": ["#q", "Enter"]},
            {"hover": "#menu"},
            {"goto": "/other"},
            {"wait_for": "#modal"},
            {"wait_ms": 250},
        ]
        (shot,) = _parse(_shot(steps=steps))
        assert [s.kind for s in shot.steps] == [
            "click",
            "fill",
            "select",
            "check",
            "press",
            "hover",
            "goto",
            "wait_for",
            "wait_ms",
        ]
        assert shot.steps[1].args == ("#q", "jane")
        assert shot.steps[8].args == (250,)

    def test_element_padding_and_mask(self):
        (shot,) = _parse(_shot(element="#card", padding=0, mask=["#secret"]))
        assert shot.element == "#card"
        assert shot.padding == 0
        assert shot.mask == ("#secret",)

    def test_keeps_file_order(self):
        shots = _parse(_shot(name="b"), _shot(name="a"))
        assert [s.name for s in shots] == ["b", "a"]

    def test_empty_manifest(self):
        assert shots_mod.parse_manifest({}) == []

    @pytest.mark.parametrize(
        ("shot", "message"),
        [
            (_shot(name="Admin Users"), "kebab-case"),
            (_shot(name=None), "kebab-case"),
            (_shot(path="users"), "path must start"),
            (_shot(user=None), "set user"),
            (_shot(user="nobody"), "set user"),
            (_shot(anonymous="yes"), "anonymous must be"),
            (_shot(anonymous=True), "exclusive"),
            (_shot(tenant="Not A Subdomain"), "tenant must be"),
            (_shot(steps="click"), "steps must be a list"),
            (_shot(steps=[{"click": "a", "hover": "b"}]), "exactly one key"),
            (_shot(steps=["click"]), "exactly one key"),
            (_shot(steps=[{"scroll": "#x"}]), "unknown step 'scroll'"),
            (_shot(steps=[{"fill": "#q"}]), "takes a pair"),
            (_shot(steps=[{"fill": ["#q"]}]), "takes a pair"),
            (_shot(steps=[{"click": ""}]), "non-empty string"),
            (_shot(steps=[{"wait_ms": -1}]), "non-negative integer"),
            (_shot(steps=[{"wait_ms": True}]), "non-negative integer"),
            (_shot(element=""), "element must be"),
            (_shot(element="#a", full_page=True), "exclusive"),
            (_shot(full_page="yes"), "full_page must be"),
            (_shot(padding=8), "padding only applies"),
            (_shot(element="#a", padding=-1), "padding must be"),
            (_shot(mask="#secret"), "mask must be"),
            (_shot(mask=[""]), "mask must be"),
            (_shot(viewport={"width": 100}), "viewport is"),
            (_shot(viewport={"width": 0, "height": 10}), "viewport is"),
            (_shot(description=3), "description must be"),
            (_shot(colour="red"), "unknown key(s): colour"),
        ],
    )
    def test_invalid_shot(self, shot, message):
        with pytest.raises(ManifestError, match=_escape(message)):
            _parse(shot)

    def test_duplicate_name(self):
        with pytest.raises(ManifestError, match="duplicate name"):
            _parse(_shot(), _shot())

    def test_shot_must_be_table(self):
        with pytest.raises(ManifestError, match="must be a table"):
            shots_mod.parse_manifest({"shot": ["x"]})

    def test_unknown_top_level_key(self):
        with pytest.raises(ManifestError, match="unknown top-level"):
            shots_mod.parse_manifest({"shots": []})

    def test_defaults_must_be_table(self):
        with pytest.raises(ManifestError, match=r"\[defaults\] must be a table"):
            shots_mod.parse_manifest({"defaults": "x"})

    def test_unknown_default_key(self):
        with pytest.raises(ManifestError, match="unknown key"):
            _parse(_shot(), defaults={"path": "/"})


def _escape(text: str) -> str:
    import re

    return re.escape(text)


class TestLoadManifest:
    def test_checked_in_manifest_parses(self):
        shots = shots_mod.load_manifest(shots_mod.DEFAULT_MANIFEST)
        assert shots
        assert all(s.tenant == "meridian-health" for s in shots)

    def test_missing_file(self, tmp_path):
        with pytest.raises(ManifestError, match="manifest not found"):
            shots_mod.load_manifest(tmp_path / "nope.toml")

    def test_bad_toml(self, tmp_path):
        path = tmp_path / "bad.toml"
        path.write_text("[[shot]\nname=")
        with pytest.raises(ManifestError, match="bad.toml"):
            shots_mod.load_manifest(path)


class TestSelectShots:
    def test_all_when_none_named(self):
        shots = _parse(_shot(name="a"), _shot(name="b"))
        assert shots_mod.select_shots(shots, None) == shots
        assert shots_mod.select_shots(shots, []) == shots

    def test_named_in_requested_order(self):
        shots = _parse(_shot(name="a"), _shot(name="b"))
        assert [s.name for s in shots_mod.select_shots(shots, ["b", "a"])] == ["b", "a"]

    def test_unknown_name(self):
        with pytest.raises(ManifestError, match="no such shot"):
            shots_mod.select_shots(_parse(_shot(name="a")), ["z"])


class TestHelpers:
    def test_dev_login_url_quotes_email(self):
        (shot,) = _parse(_shot(user="jane+docs@example.com"))
        assert shots_mod.dev_login_url(shot) == (
            "https://meridian-health.weftid.localhost/dev/login?email=jane%2Bdocs%40example.com"
        )

    def test_padded_clip(self):
        box = {"x": 100.0, "y": 200.0, "width": 300.0, "height": 50.0}
        assert shots_mod.padded_clip(box, 16, (1280.0, 2000.0)) == {
            "x": 84.0,
            "y": 184.0,
            "width": 332.0,
            "height": 82.0,
        }

    def test_padded_clip_stays_on_page(self):
        box = {"x": 5.0, "y": 0.0, "width": 1270.0, "height": 100.0}
        assert shots_mod.padded_clip(box, 16, (1280.0, 110.0)) == {
            "x": 0.0,
            "y": 0.0,
            "width": 1280.0,
            "height": 110.0,
        }


class TestCli:
    def _manifest(self, tmp_path):
        path = tmp_path / "shots.toml"
        path.write_text(
            '[defaults]\nuser = "admin@example.com"\n\n'
            '[[shot]]\nname = "admin-users"\npath = "/users"\ndescription = "Users list"\n\n'
            '[[shot]]\nname = "login"\npath = "/login"\nanonymous = true\n'
        )
        return path

    def test_list(self, tmp_path, capsys):
        assert shots_mod.main(["--manifest", str(self._manifest(tmp_path)), "--list"]) == 0
        out = capsys.readouterr().out
        assert "admin-users" in out
        assert "meridian-health/users" in out
        assert "Users list" in out
        assert "anonymous" in out

    def test_list_only(self, tmp_path, capsys):
        manifest = str(self._manifest(tmp_path))
        assert shots_mod.main(["--manifest", manifest, "--list", "--only", "login"]) == 0
        assert "admin-users" not in capsys.readouterr().out

    def test_manifest_error_exits_2(self, tmp_path, capsys):
        assert shots_mod.main(["--manifest", str(tmp_path / "missing.toml")]) == 2
        assert "manifest not found" in capsys.readouterr().err

    def test_unknown_only_exits_2(self, tmp_path, capsys):
        manifest = str(self._manifest(tmp_path))
        assert shots_mod.main(["--manifest", manifest, "--only", "nope"]) == 2
        assert "no such shot" in capsys.readouterr().err
