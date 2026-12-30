"""Makes site/preview.png, the picture that LinkedIn and others show with a link to the page. Run it after build.py.

    python preview.py               # Reads the projects from .repos/
    python preview.py --repos ..
"""
import argparse
from html import escape
from pathlib import Path

from playwright.sync_api import Error, sync_playwright

from build import HERE, collect

SIZE = {"width": 1200, "height": 630}
# The picture uses Arial, or Liberation Sans on Linux, which has the same widths. So it looks the same wherever it is made

def picture(data: dict) -> str:
    figures = [data[part]["figure"] for part in ("ssh", "coverage", "rules_or_ai")]
    cards = "".join(f"<li><strong>{escape(figure.value)}</strong>{escape(figure.label)}</li>" for figure in figures)
    return f"""<!doctype html><meta charset="utf-8"><style>
        * {{ box-sizing: border-box; margin: 0; }}
        body {{ width: 1200px; height: 630px; padding: 60px 64px; background: #f7f7f5; color: #191919; font: 29px/1.3 Arial, "Liberation Sans", sans-serif;
               border-top: 14px solid #1b64be; display: flex; flex-direction: column; justify-content: space-between; }}
        h1 {{ font-size: 60px; line-height: 1.1; letter-spacing: -.01em; }}
        ul {{ list-style: none; padding: 0; display: grid; grid-template-columns: 1fr .85fr 1.3fr; gap: 20px; }}
        li {{ background: #fff; border: 2px solid #dededb; border-radius: 14px; padding: 20px 24px; }}
        strong {{ display: block; font-size: 53px; line-height: 1.15; white-space: nowrap; }}
        p {{ color: #5c5c5c; }}
    </style><h1>Catching attacks in logs, and keeping AI agents within their limits</h1><ul>{cards}</ul><p>Five security projects by Rahul Venkat, with measured results</p>"""

def draw(data: dict, target: Path) -> None:
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except Error:  # No browser from Playwright: use the installed Chrome
            browser = playwright.chromium.launch(channel="chrome")
        page = browser.new_page(viewport=SIZE)
        page.set_content(picture(data))
        if page.evaluate("document.documentElement.scrollHeight > innerHeight || [...document.querySelectorAll('li, h1')].some(e => e.scrollWidth > e.clientWidth) || document.querySelector('h1').offsetHeight > 150"):
            raise SystemExit("[PREVIEW] The text doesn't fit in the picture")
        target.parent.mkdir(exist_ok=True)
        page.screenshot(path=target)
        browser.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Makes site/preview.png")
    parser.add_argument("--repos", type=Path, default=HERE / ".repos")
    draw(collect(parser.parse_args().repos, check_ci=False), HERE / "site/preview.png")
    print("[PREVIEW] Wrote site/preview.png")
