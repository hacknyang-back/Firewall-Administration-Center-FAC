"""Old → candidate → candidate again on one loopback origin. No Lab or personal data.

FAC_RUN=tests/bench/revisit.py tests/agent/run_rootless.sh OLD_SOURCE
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apart import isolated


@contextmanager
def server(folder, data, port):
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app",
                             "--port", str(port), "--log-level", "error"], cwd=folder / "backend",
                            env=dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_RESTORE_ON_START="0",
                                     PYTHONDONTWRITEBYTECODE="1"))
    try:
        for _ in range(160):
            try:
                with urlopen(f"http://127.0.0.1:{port}/api/config", timeout=2) as response:
                    cfg = json.load(response)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("No local server")
        yield cfg
    finally:
        proc.terminate()
        proc.wait(15)


def answers(page):
    return page.evaluate("JSON.parse(localStorage.getItem('fac.edu.academy'))")


def participate(page, url, unit):
    page.goto(url + unit)
    article = page.locator(f'.ac-unit[data-unit="{unit}"]')
    article.locator("footer").wait_for()
    for q in article.locator(".ac-tries .edu-quiz-q").all():
        if q.locator("button.edu-quiz-opt").count():
            q.locator("button.edu-quiz-opt").first.click()
            assert q.locator(".edu-quiz-fb").is_visible()
        else:
            q.locator("summary").click()
            assert q.locator("details").evaluate("d => d.open")
    page.wait_for_timeout(120)
    assert len(answers(page)[unit]) == article.locator(".ac-tries .edu-quiz-q").count()


def main(old):
    assert isolated()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"http://127.0.0.1:{port}/#/academy/"
    with tempfile.TemporaryDirectory() as data, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ["FAC_CHROME"], args=["--no-sandbox"])
        page = browser.new_page(reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.add_init_script("if (location.protocol === 'http:') localStorage.setItem('fac.lang','ko')")
        with server(old, data, port) as before:
            participate(page, url, "01")
            initial = answers(page)
            page.goto("about:blank")
        with server(Path.cwd(), data, port) as after:
            assert before == after
            page.goto(url)
            page.locator(".ac-parts").wait_for()
            assert answers(page) == initial and len(initial) == 1
            for i in range(2, 20):
                participate(page, url, f"{i:02}")
            final = answers(page)
            assert len(final) == 19 and final["01"] == initial["01"]
            page.goto("about:blank")
        with server(Path.cwd(), data, port) as restored:
            assert restored == before
            page.goto(url)
            page.locator(".ac-parts").wait_for()
            assert page.locator(".ac-parts .edu-lesson-list a").count() == 19
            for i in range(1, 20):
                page.goto(url + f"{i:02}")
                page.locator(f'.ac-unit[data-unit="{i:02}"] footer').wait_for()
                assert not page.locator(".ac-tries .edu-quiz-fb:visible").count()
            assert answers(page) == final and not errors, errors
            print("19 units revisited, preserved responses", sum(map(len, final.values())))
        browser.close()


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
