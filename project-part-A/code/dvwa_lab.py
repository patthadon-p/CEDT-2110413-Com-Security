"""Helpers for the local DVWA lab (Term Project Part A).

Everything here talks to the DVWA container started by docker-compose.yml,
published on 127.0.0.1 only. Nothing is sent anywhere else.
"""
from __future__ import annotations

import hashlib
import html
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

BASE = "http://127.0.0.1:4280"
CONTAINER = "dvwa-part-a-dvwa-1"
WEBROOT = "/var/www/html"

HERE = Path(__file__).resolve().parent
IMAGES = HERE.parent / "images"

# Headless Chromium already cached by Playwright on this machine.
CHROME = os.environ.get(
    "DVWA_CHROME",
    str(Path.home() / ".cache/ms-playwright/chromium_headless_shell-1243/"
        "chrome-headless-shell-linux64/chrome-headless-shell"),
)


# --------------------------------------------------------------------------- #
# Browser helpers
# --------------------------------------------------------------------------- #
def login(page, user: str = "admin", password: str = "password") -> None:
    """Log in to DVWA and force the Low security level."""
    page.context.clear_cookies()
    page.goto(f"{BASE}/login.php")
    page.fill("input[name=username]", user)
    page.fill("input[name=password]", password)
    page.click("input[name=Login]")
    page.context.add_cookies([{"name": "security", "value": "low",
                               "url": BASE}])


def reset_database(page) -> None:
    """Click 'Create / Reset Database' on setup.php (restores default data)."""
    page.goto(f"{BASE}/setup.php")
    page.click("input[name=create_db]")
    page.wait_for_load_state("networkidle")


def shot(page, name: str, selector: str = "#main_body") -> Path:
    """Screenshot one element (default: DVWA's main content area)."""
    IMAGES.mkdir(exist_ok=True)
    out = IMAGES / f"{name}.png"
    page.locator(selector).first.screenshot(path=str(out))
    return out


def annotate(page, text: str, ok: bool) -> None:
    """Add a clearly labelled note from this script above the page content.

    Used where the evidence is not visible on the page by itself (e.g. a
    JavaScript alert(), which headless Chromium does not draw).
    """
    colour = "#1b7f3a" if ok else "#b00020"
    page.evaluate(
        """([t, c]) => {
            const d = document.createElement('div');
            d.textContent = t;
            d.style.cssText = `border:2px dashed ${c};color:${c};padding:6px;
                margin:6px 0;font:bold 13px monospace;background:#fff`;
            const m = document.querySelector('#evidence, .vulnerable_code_area, #main_body')
                      || document.body;
            m.prepend(d);
        }""",
        [f"[evidence script] {text}", colour],
    )


def capture(page, name: str, title: str, lines: list[str]) -> Path:
    """Render real HTTP request/response text as a terminal-style image.

    Used for evidence that lives in headers/cookies rather than on the page.
    """
    body = html.escape("\n".join(lines))
    page.set_content(f"""
      <div id="cap" style="width:820px;font:13px/1.45 monospace;
           background:#1e1e1e;color:#e6e6e6;padding:14px;border-radius:6px">
        <div style="color:#8fd18f;font-weight:bold;margin-bottom:8px">
          {html.escape(title)}</div><pre style="margin:0;white-space:pre-wrap">{body}</pre>
      </div>""")
    return shot(page, name, "#cap")


# --------------------------------------------------------------------------- #
# Container helpers: swap a fixed file in, then restore the original
# --------------------------------------------------------------------------- #
def _sha256_in_container(path: str) -> str:
    out = subprocess.run(["docker", "exec", CONTAINER, "sha256sum", path],
                         check=True, capture_output=True, text=True).stdout
    return out.split()[0]


def _wait_for_opcache() -> None:
    # php-lab.ini sets opcache.revalidate_freq=0, so PHP re-checks the file
    # on every request; a short pause covers the 1-second mtime resolution.
    time.sleep(1.1)


def _exists_in_container(path: str) -> bool:
    return subprocess.run(["docker", "exec", CONTAINER, "test", "-f", path]
                          ).returncode == 0


def _docker_cp(src: str, dst: str) -> None:
    subprocess.run(["docker", "cp", src, dst], check=True,
                   capture_output=True)


@contextmanager
def fixed(*pairs: tuple[str, str]):
    """Temporarily replace container files with our fixed versions.

    pairs: (local fixed file in code/, path relative to the web root).
    On exit every original is copied back and checked by SHA-256.
    """
    saved = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for i, (local, remote) in enumerate(pairs):
                remote = f"{WEBROOT}/{remote}"
                backup = os.path.join(tmp, f"orig{i}")
                if _exists_in_container(remote):
                    before = _sha256_in_container(remote)
                    _docker_cp(f"{CONTAINER}:{remote}", backup)
                else:                      # a file our fix adds
                    before = backup = None
                saved.append((backup, remote, before))
                _docker_cp(str(HERE / local), f"{CONTAINER}:{remote}")
                # Keep the web server's ownership/permissions.
                subprocess.run(["docker", "exec", CONTAINER, "chown",
                                "www-data:www-data", remote], check=False)
                container_sh(f"touch '{remote}'")
            _wait_for_opcache()
            yield
        finally:
            for backup, remote, before in saved:
                if backup is None:
                    container_sh(f"rm -f '{remote}'")
                    continue
                _docker_cp(backup, f"{CONTAINER}:{remote}")
                container_sh(f"touch '{remote}'")
                after = _sha256_in_container(remote)
                if after != before:
                    raise RuntimeError(f"restore failed for {remote}")
            _wait_for_opcache()


def container_sh(cmd: str) -> str:
    """Run a shell command in the DVWA container (used for clean-up only)."""
    return subprocess.run(["docker", "exec", CONTAINER, "sh", "-c", cmd],
                          check=True, capture_output=True, text=True).stdout
