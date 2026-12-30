"""Opens the built page in a real browser."""
import dataclasses
import re
import struct
import subprocess
import sys

import pytest
from conftest import ROOT

import build

sync_api = pytest.importorskip("playwright.sync_api")

@pytest.fixture(scope="module")
def html(repos):
    return build.build(repos, check_ci=False)

@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except sync_api.Error:  # No browser from Playwright: use the installed Chrome
            browser = playwright.chromium.launch(channel="chrome")
        yield browser
        browser.close()

@pytest.fixture
def open_page(browser, tmp_path):
    pages, problems = [], []
    def open_page(html: str, width=1440, height=900, **options):
        (tmp_path / "index.html").write_text(html, encoding="utf-8")
        page = browser.new_page(viewport={"width": width, "height": height}, **options)
        page.on("console", lambda message: problems.append(message.text))
        page.on("pageerror", lambda error: problems.append(str(error)))
        page.on("request", lambda request: request.url.startswith(("file:", "data:")) or problems.append(request.url))
        page.goto((tmp_path / "index.html").as_uri())
        pages.append(page)
        return page
    yield open_page
    for page in pages:
        page.close()
    assert not problems  # No errors, and nothing loaded from elsewhere

def overflow(page) -> list[str]:
    """Elements whose text doesn't fit in them."""
    return page.evaluate("""[...document.querySelectorAll('button, .tile, h2, h3, li, td, p')]
        .filter(e => e.offsetParent && !e.closest('.unseen') && (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 3) && getComputedStyle(e).display !== 'inline')
        .map(e => e.textContent)""")

def split_words(page) -> list[str]:
    """Words that are broken over two lines, or stick out of their box."""
    return page.evaluate("""() => { const bad = [];
        for (const e of document.querySelectorAll('.stage button, .stage h3, .tile, .project, #step li, #step th, #step td')) {
            if (!e.offsetParent) continue;
            const box = e.getBoundingClientRect(), texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
            while (texts.nextNode()) for (const word of texts.currentNode.data.matchAll(/[^\\s\\-\\/]+/g)) {
                const range = document.createRange();
                range.setStart(texts.currentNode, word.index);
                range.setEnd(texts.currentNode, word.index + word[0].length);
                const parts = [...range.getClientRects()];
                if (new Set(parts.map(part => Math.round(part.top))).size > 1 || parts.some(part => part.right > box.right + 1)) bad.push(word[0]);
            }
        }
        return bad; }""")

@pytest.mark.parametrize("width", [390, 600, 768, 1000, 1001, 1024, 1100, 1150, 1200, 1279, 1280, 1366, 1440, 1920])
def test_no_word_is_split(open_page, html, width):
    page = open_page(html, width, 900)
    assert split_words(page) == []
    page.click("#start")
    for step in range(6):
        page.keyboard.press("s")
        assert split_words(page) == [], step
        page.keyboard.press("ArrowRight")

def test_without_javascript(open_page, html):
    page = open_page(html, java_script_enabled=False)
    assert [page.locator(part).count() for part in (".project", ".tile", ".stage button", "#footer a")] == [5, 6, 29, 2]
    assert all(page.locator(part).first.is_visible() for part in (".project", ".tile", ".stage button", "#footer a", "noscript p"))
    assert page.locator(".project").first.get_attribute("href") == "https://github.com/rrahulvenkat/ssh-detection-eval"
    assert not any(page.locator(part).is_visible() for part in ("#start", "#theme", "#demo"))

def test_link_preview(open_page, html):
    page = open_page(html)
    tags = {name: page.locator(f'meta[property="og:{name}"]').get_attribute("content") for name in ("title", "description", "url", "image")}
    assert all(tags.values()) and tags["url"] == build.PAGE and tags["image"] == build.PAGE + "preview.png"
    assert page.locator('meta[name="twitter:card"]').get_attribute("content") == "summary_large_image"

def test_preview_picture(repos, tmp_path):
    """In a process of its own, because Playwright can't run twice in one."""
    code = "import sys, preview, build; from pathlib import Path; preview.draw(build.collect(Path(sys.argv[1]), False), Path(sys.argv[2]))"
    subprocess.run([sys.executable, "-c", code, str(repos), str(tmp_path / "preview.png")], check=True, cwd=ROOT)
    header = (tmp_path / "preview.png").read_bytes()[:24]
    assert header[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", header[16:]) == (1200, 630)

@pytest.mark.parametrize("width, height", [(1440, 900), (1280, 800), (390, 844)])
def test_everything_fits(open_page, html, width, height):
    page = open_page(html, width, height)
    size = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.scrollHeight]")
    assert size[0] <= width and overflow(page) == []
    assert size[1] <= height or width == 390  # A phone scrolls
    page.click("#start")
    for step in range(6):
        page.keyboard.press("s")
        assert page.evaluate("document.querySelector('#demo').scrollWidth <= innerWidth"), step
        assert overflow(page) == [], step
        assert width == 390 or page.evaluate("document.querySelector('#demo').scrollHeight <= innerHeight"), step
        page.keyboard.press("ArrowRight")
    assert page.locator("#demo").is_hidden()

def test_demo_by_keyboard(open_page, html):
    page = open_page(html)
    page.locator("#start").focus()
    page.keyboard.press("Enter")
    headings = [page.locator("#step h2").inner_text()]
    for _ in range(5):
        page.keyboard.press("PageDown")  # What a clicker sends
        headings.append(page.locator("#step h2").inner_text())
    assert len(set(headings)) == 6 and headings[1] == "An attack, caught on try 5 of 286"
    page.keyboard.press("PageUp")
    assert page.locator("#step h2").inner_text() == headings[4]
    page.click("#exit")
    assert page.locator("#demo").is_hidden() and page.evaluate("document.activeElement.id") == "start"
    page.keyboard.press("ArrowRight")
    assert page.locator("#demo").is_hidden()

def test_replay(open_page, html):
    page = open_page(html)
    page.click("#start")
    page.keyboard.press("ArrowRight")
    tries = lambda: int(page.locator(".counts strong").nth(1).inner_text())
    alert = page.locator("#step .banner")
    assert tries() < 5 and not alert.is_visible()
    page.keyboard.press(" ")
    paused = page.locator(".counts").inner_text(), page.evaluate("replay.at")
    page.wait_for_timeout(1200)
    assert paused == (page.locator(".counts").inner_text(), page.evaluate("replay.at")) and page.locator("#pause").inner_text() == "Play"
    page.keyboard.press(" ")
    for _ in range(150):  # wait_for_function() needs eval, which the page's policy forbids
        if page.evaluate("replay.at") > 8.1:
            break
        page.wait_for_timeout(100)
    assert alert.is_visible() and "HIGH" in alert.inner_text() and 5 <= tries() < 20
    page.click("#skip")
    assert tries() == 286 and "281 attempts" in page.locator("#step").inner_text() and page.locator("#pause").is_disabled()
    page.click("#restart")
    assert tries() < 5 and not alert.is_visible()
    page.keyboard.press("ArrowRight")  # Leaving a running replay mustn't disturb the next step
    page.wait_for_timeout(300)
    assert "Blocked" not in page.locator("#step").inner_text() and page.evaluate("replay.length") == 18

def test_less_motion_shows_the_end_at_once(open_page, html):
    page = open_page(html, reduced_motion="reduce")
    page.click("#start")
    page.keyboard.press("ArrowRight")
    assert page.locator(".counts strong").nth(1).inner_text() == "286"

def test_details_and_sources(open_page, html):
    page = open_page(html)
    assert page.locator(".tile").count() == 6
    for i in range(6):
        assert re.match(r"https://github\.com/rrahulvenkat/[\w-]+/blob/[0-9a-f]{40}/", page.locator(".tile").nth(i).get_attribute("href"))
    page.click(".project >> text=AgentGuard")
    assert "76 tests passed" in page.locator("#details").inner_text()
    page.keyboard.press("Escape")
    page.click(".stage >> text=Brute Force")
    assert "T1110" in page.locator("#details").inner_text() and "brute-force" in page.locator("#details").inner_text()
    page.keyboard.press("Escape")
    assert page.locator(".stage button").count() == 29
    assert page.locator("#gaps").inner_text() == "Nothing covered yet: Resource Development, Collection, Exfiltration."
    assert "shown at an earlier stage" in page.locator(".stage", has_text="Privilege Escalation").inner_text()

def test_details_inside_the_demo(open_page, html):
    page = open_page(html)
    page.click("#start")
    for _ in range(4):
        page.keyboard.press("ArrowRight")
    page.click("#step .stage >> text=Brute Force")
    page.keyboard.press("ArrowRight")  # Doesn't change the step behind the window
    page.keyboard.press("Escape")
    assert page.locator("#demo").is_visible() and "29 attack techniques" in page.locator("#step h2").inner_text()

def test_hostile_text_stays_text(open_page, repos):
    data = build.read_all(repos, build.json.loads((ROOT / "attack_names.json").read_text()))
    evil = "\"><img src=x onerror=alert(3)></script><script>alert(1)</script><img src=x onerror=alert(2)>{{POLICY}}"
    data["agent"] |= {"hidden": evil, "reason": evil}
    data["articles"][0]["title"] = evil
    data["ssh"]["figure"] = dataclasses.replace(data["ssh"]["figure"], value=evil, label=evil, note=evil)
    data["coverage"]["techniques"][0] |= {"name": evil, "found_by": [evil]}
    data |= {"attack": build.read_recording(ROOT / "recordings/ssh_attack.json"), "names_source": evil, "owner": build.OWNER, "ci": {}, "built": evil}
    page = open_page(build.render(data, (ROOT / "template.html").read_text(encoding="utf-8")))
    page.on("dialog", lambda dialog: pytest.fail("A script from the data ran"))
    page.click("#start")
    page.keyboard.press("ArrowRight")
    page.keyboard.press("ArrowRight")
    page.keyboard.press("s")
    assert evil in page.locator("#step mark").inner_text()
    assert page.locator("img").count() == 0 and page.locator("script").count() == 2

@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_contrast(open_page, html, scheme):
    page = open_page(html, color_scheme=scheme)
    colours = page.evaluate("""(() => { const s = getComputedStyle(document.documentElement);
        return Object.fromEntries(['page','card','tint','text','soft','accent','on-accent','alert','alert-tint'].map(n => [n, s.getPropertyValue('--' + n).trim()])) })()""")
    def light(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        return sum(w * (c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4) for w, c in zip((.2126, .7152, .0722), parts))
    for text, behind in [("text", "page"), ("text", "card"), ("soft", "page"), ("soft", "card"), ("soft", "tint"), ("accent", "page"), ("accent", "card"),
                         ("on-accent", "accent"), ("alert", "alert-tint"), ("text", "alert-tint"), ("alert", "page")]:
        high, low = sorted((light(colours[text]), light(colours[behind])), reverse=True)
        assert (high + .05) / (low + .05) >= 4.5, (text, behind)
