#!/usr/bin/env python3
"""Capture documentation screenshots from the dev stack with Playwright.

Each screenshot is declared in a TOML manifest (``dev/screenshots.toml`` by
default) and written to ``docs/assets/screenshots/<name>.png``. The manifest
lives outside ``docs/`` so the docs build does not publish it. A shot names the page, the user to
sign in as (through the dev-only ``/dev/login`` endpoint), the steps that put
the page into the wanted state, and optionally an element to crop to and
selectors to mask.

Runs on the host, against the running dev stack (``make up``) seeded with the
Meridian Health tenant (``make seed-dev``)::

    poetry run python dev/screenshots.py                 # every shot
    poetry run python dev/screenshots.py --only NAME     # one or more shots
    poetry run python dev/screenshots.py --list          # names and pages

Manifest format::

    [defaults]                       # optional; values every shot inherits
    tenant = "meridian-health"
    user = "admin@meridian-health.dev"

    [[shot]]
    name = "admin-oidc-client-registration"   # file name, kebab-case
    description = "Client Registration page"  # optional, for --list
    path = "/settings/oauth2/clients"         # tenant-relative URL
    user = "admin@meridian-health.dev"        # omit with anonymous = true
    anonymous = false                         # capture signed out
    tenant = "meridian-health"                # subdomain
    steps = [                                 # optional, run in order
        { click = "role=link[name='Meridian Okta']" },
        { fill = ["#search", "jane"] },
        { select = ["#role", "admin"] },
        { check = "#enabled" },
        { press = ["#search", "Enter"] },
        { hover = "#menu" },
        { goto = "/other/path" },
        { wait_for = "#modal:not(.hidden)" },
        { wait_ms = 300 },
    ]
    element = "#details-card"                 # optional: crop to this element
    padding = 16                              # page pixels kept around element
    full_page = false                         # capture the whole scroll height
    mask = ["#client-secret"]                 # optional: boxes painted over
    viewport = { width = 1280, height = 800 } # optional

Selectors are Playwright selectors, so ``text=...`` and ``role=...[name=...]``
work as well as CSS. Prefer reaching a record by clicking its name from a list
over putting its id in ``path``: ids change every time the database is seeded.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "dev" / "screenshots.toml"
DEFAULT_OUT = ROOT / "docs" / "assets" / "screenshots"
BASE_DOMAIN = "weftid.localhost"
DEFAULT_TENANT = "meridian-health"
DEFAULT_VIEWPORT = {"width": 1280, "height": 800}
DEVICE_SCALE_FACTOR = 2
NAVIGATION_TIMEOUT_MS = 15000
DEFAULT_PADDING = 16
# Masked boxes are painted a neutral grey (Playwright defaults to magenta).
MASK_COLOR = "#D1D5DB"

NAME_PATTERN = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SHOT_KEYS = {
    "name",
    "description",
    "path",
    "user",
    "anonymous",
    "tenant",
    "steps",
    "element",
    "padding",
    "full_page",
    "mask",
    "viewport",
}
DEFAULT_KEYS = {"tenant", "user", "viewport"}
# Step kind -> number of arguments (1 means a bare value, 2 means a pair).
STEP_KINDS = {
    "click": 1,
    "fill": 2,
    "select": 2,
    "check": 1,
    "press": 2,
    "hover": 1,
    "goto": 1,
    "wait_for": 1,
    "wait_ms": 1,
}


class ManifestError(ValueError):
    """The manifest is malformed."""


@dataclass(frozen=True)
class Step:
    kind: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class Shot:
    name: str
    path: str
    tenant: str
    user: str | None
    description: str = ""
    steps: tuple[Step, ...] = ()
    element: str | None = None
    padding: int = DEFAULT_PADDING
    full_page: bool = False
    mask: tuple[str, ...] = ()
    viewport: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_VIEWPORT))

    @property
    def base_url(self) -> str:
        return tenant_base_url(self.tenant)


def tenant_base_url(tenant: str) -> str:
    return f"https://{tenant}.{BASE_DOMAIN}"


def _parse_step(raw: Any, where: str) -> Step:
    if not isinstance(raw, dict) or len(raw) != 1:
        raise ManifestError(f"{where}: a step is a table with exactly one key")
    kind, value = next(iter(raw.items()))
    if kind not in STEP_KINDS:
        raise ManifestError(f"{where}: unknown step '{kind}' (one of {', '.join(STEP_KINDS)})")
    if STEP_KINDS[kind] == 2:
        if not (isinstance(value, list) and len(value) == 2):
            raise ManifestError(f"{where}: '{kind}' takes a pair, e.g. {kind} = [selector, value]")
        return Step(kind, (str(value[0]), str(value[1])))
    if kind == "wait_ms":
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ManifestError(f"{where}: 'wait_ms' takes a non-negative integer")
        return Step(kind, (value,))
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{where}: '{kind}' takes a non-empty string")
    return Step(kind, (value,))


def _parse_viewport(raw: Any, where: str) -> dict[str, int]:
    if (
        not isinstance(raw, dict)
        or set(raw) != {"width", "height"}
        or not all(isinstance(v, int) and v > 0 for v in raw.values())
    ):
        raise ManifestError(f"{where}: viewport is {{ width = <int>, height = <int> }}")
    return {"width": raw["width"], "height": raw["height"]}


def parse_manifest(data: dict[str, Any]) -> list[Shot]:
    """Validate a parsed manifest and return its shots, in file order."""
    unknown_top = set(data) - {"defaults", "shot"}
    if unknown_top:
        raise ManifestError(f"unknown top-level key(s): {', '.join(sorted(unknown_top))}")
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ManifestError("[defaults] must be a table")
    unknown_defaults = set(defaults) - DEFAULT_KEYS
    if unknown_defaults:
        raise ManifestError(f"[defaults]: unknown key(s): {', '.join(sorted(unknown_defaults))}")

    shots: list[Shot] = []
    seen: set[str] = set()
    for index, raw in enumerate(data.get("shot", [])):
        where = f"shot #{index + 1}"
        if not isinstance(raw, dict):
            raise ManifestError(f"{where}: must be a table")
        name = raw.get("name")
        if not isinstance(name, str) or not NAME_PATTERN.match(name):
            raise ManifestError(f"{where}: name must be kebab-case, e.g. admin-users-list")
        where = f"shot '{name}'"
        if name in seen:
            raise ManifestError(f"{where}: duplicate name")
        seen.add(name)
        unknown = set(raw) - SHOT_KEYS
        if unknown:
            raise ManifestError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")

        path = raw.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            raise ManifestError(f"{where}: path must start with '/'")

        anonymous = raw.get("anonymous", False)
        if not isinstance(anonymous, bool):
            raise ManifestError(f"{where}: anonymous must be true or false")
        user = None if anonymous else raw.get("user", defaults.get("user"))
        if not anonymous and not (isinstance(user, str) and "@" in user):
            raise ManifestError(f"{where}: set user (an email) or anonymous = true")
        if anonymous and "user" in raw:
            raise ManifestError(f"{where}: user and anonymous = true are exclusive")

        tenant = raw.get("tenant", defaults.get("tenant", DEFAULT_TENANT))
        if not isinstance(tenant, str) or not NAME_PATTERN.match(tenant):
            raise ManifestError(f"{where}: tenant must be a subdomain")

        steps_raw = raw.get("steps", [])
        if not isinstance(steps_raw, list):
            raise ManifestError(f"{where}: steps must be a list")
        steps = tuple(
            _parse_step(step, f"{where}, step {i + 1}") for i, step in enumerate(steps_raw)
        )

        element = raw.get("element")
        if element is not None and (not isinstance(element, str) or not element):
            raise ManifestError(f"{where}: element must be a selector")
        padding = raw.get("padding", DEFAULT_PADDING)
        if not isinstance(padding, int) or isinstance(padding, bool) or padding < 0:
            raise ManifestError(f"{where}: padding must be a non-negative integer")
        if "padding" in raw and not element:
            raise ManifestError(f"{where}: padding only applies with element")
        full_page = raw.get("full_page", False)
        if not isinstance(full_page, bool):
            raise ManifestError(f"{where}: full_page must be true or false")
        if element and full_page:
            raise ManifestError(f"{where}: element and full_page are exclusive")

        mask = raw.get("mask", [])
        if not isinstance(mask, list) or not all(isinstance(m, str) and m for m in mask):
            raise ManifestError(f"{where}: mask must be a list of selectors")

        viewport_raw = raw.get("viewport", defaults.get("viewport"))
        viewport = (
            _parse_viewport(viewport_raw, where)
            if viewport_raw is not None
            else dict(DEFAULT_VIEWPORT)
        )

        description = raw.get("description", "")
        if not isinstance(description, str):
            raise ManifestError(f"{where}: description must be a string")

        shots.append(
            Shot(
                name=name,
                path=path,
                tenant=tenant,
                user=user,
                description=description,
                steps=steps,
                element=element,
                padding=padding,
                full_page=full_page,
                mask=tuple(mask),
                viewport=viewport,
            )
        )
    return shots


def load_manifest(path: Path) -> list[Shot]:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ManifestError(f"manifest not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    return parse_manifest(data)


def select_shots(shots: list[Shot], only: list[str] | None) -> list[Shot]:
    """Return the named shots (all when ``only`` is empty), refusing unknown names."""
    if not only:
        return shots
    by_name = {shot.name: shot for shot in shots}
    missing = [name for name in only if name not in by_name]
    if missing:
        raise ManifestError(f"no such shot(s): {', '.join(missing)}")
    return [by_name[name] for name in only]


def padded_clip(
    box: dict[str, float], padding: int, page: tuple[float, float]
) -> dict[str, float]:
    """Grow an element's box by ``padding`` on every side, kept within the page."""
    width, height = page
    x = max(0.0, box["x"] - padding)
    y = max(0.0, box["y"] - padding)
    right = min(width, box["x"] + box["width"] + padding)
    bottom = min(height, box["y"] + box["height"] + padding)
    return {"x": x, "y": y, "width": right - x, "height": bottom - y}


def page_size(page: Any) -> tuple[float, float]:
    size = page.evaluate(
        "[document.documentElement.scrollWidth, document.documentElement.scrollHeight]"
    )
    return float(size[0]), float(size[1])


def dev_login_url(shot: Shot) -> str:
    assert shot.user is not None
    return f"{shot.base_url}/dev/login?email={quote(shot.user)}"


# ---------------------------------------------------------------------------
# Capture (needs a browser; not unit tested)
# ---------------------------------------------------------------------------

# Runs before any page script: forces the light theme (base.html reads the
# stored theme first and only falls back to the OS preference for "system")
# and pre-dismisses the cookie notice so it never covers a capture.
_PAGE_INIT_SCRIPT = (
    "try { localStorage.setItem('theme', 'light');"
    " localStorage.setItem('cookie_notice_dismissed', '1'); } catch (e) {}"
)

# Hides the blinking caret and stops transitions so captures are stable.
_STABILIZE_CSS = (
    "*, *::before, *::after { transition: none !important; animation: none !important;"
    " caret-color: transparent !important; }"
)


def _run_step(page: Any, step: Step, base_url: str) -> None:
    kind, args = step.kind, step.args
    if kind == "click":
        page.locator(args[0]).first.click()
    elif kind == "fill":
        page.locator(args[0]).first.fill(args[1])
    elif kind == "select":
        page.locator(args[0]).first.select_option(args[1])
    elif kind == "check":
        page.locator(args[0]).first.check()
    elif kind == "press":
        page.locator(args[0]).first.press(args[1])
    elif kind == "hover":
        page.locator(args[0]).first.hover()
    elif kind == "goto":
        page.goto(f"{base_url}{args[0]}")
    elif kind == "wait_for":
        page.locator(args[0]).first.wait_for(state="visible")
    elif kind == "wait_ms":
        page.wait_for_timeout(args[0])
    page.wait_for_load_state("networkidle")


def capture(shot: Shot, browser: Any, out_dir: Path) -> Path:
    context = browser.new_context(
        ignore_https_errors=True,
        viewport=shot.viewport,
        device_scale_factor=DEVICE_SCALE_FACTOR,
        color_scheme="light",
        locale="en-US",
        timezone_id="UTC",
    )
    context.set_default_timeout(NAVIGATION_TIMEOUT_MS)
    context.add_init_script(_PAGE_INIT_SCRIPT)
    try:
        page = context.new_page()
        if shot.user:
            response = page.goto(dev_login_url(shot))
            if response is not None and response.status == 404:
                raise RuntimeError(
                    f"{shot.name}: no user {shot.user} in tenant {shot.tenant} "
                    "(run make seed-dev, or fix the user)"
                )
        page.goto(f"{shot.base_url}{shot.path}")
        page.wait_for_load_state("networkidle")
        page.add_style_tag(content=_STABILIZE_CSS)
        for step in shot.steps:
            _run_step(page, step, shot.base_url)
        # Drop focus so the last filled field shows no focus ring.
        page.evaluate("document.activeElement && document.activeElement.blur()")
        masks = [page.locator(selector) for selector in shot.mask]
        target = out_dir / f"{shot.name}.png"
        if shot.element:
            element = page.locator(shot.element).first
            element.wait_for(state="visible")
            # Page coordinates (bounding_box() is viewport-relative), since the
            # clip applies to the full page.
            box = element.evaluate(
                "e => { const r = e.getBoundingClientRect();"
                " return {x: r.x + window.scrollX, y: r.y + window.scrollY,"
                " width: r.width, height: r.height}; }"
            )
            page.screenshot(
                path=str(target),
                full_page=True,
                clip=padded_clip(box, shot.padding, page_size(page)),
                mask=masks,
                mask_color=MASK_COLOR,
            )
        else:
            page.screenshot(
                path=str(target), full_page=shot.full_page, mask=masks, mask_color=MASK_COLOR
            )
        return target
    finally:
        context.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--out", type=Path, help="output directory (default: docs/assets/screenshots)")
    parser.add_argument("--only", nargs="+", metavar="NAME", help="capture only these shots")
    parser.add_argument("--list", action="store_true", help="list shots and exit")
    parser.add_argument("--headed", action="store_true", help="show the browser")
    args = parser.parse_args(argv)

    try:
        shots = select_shots(load_manifest(args.manifest), args.only)
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.list:
        for shot in shots:
            who = shot.user or "anonymous"
            print(f"{shot.name:45} {shot.tenant}{shot.path}  ({who})  {shot.description}")
        return 0

    out_dir = args.out or DEFAULT_OUT
    out_dir.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    failures = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not args.headed)
        try:
            for shot in shots:
                try:
                    target = capture(shot, browser, out_dir)
                except (PlaywrightError, RuntimeError) as exc:
                    failures += 1
                    first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else exc
                    print(f"FAIL {shot.name}: {first_line}", file=sys.stderr)
                    continue
                print(f"ok   {shot.name} -> {target.relative_to(ROOT) if target.is_relative_to(ROOT) else target}")
        finally:
            browser.close()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
