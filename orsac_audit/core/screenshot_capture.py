"""
Automatic screenshot capture using Playwright
Safe, read-only, non-destructive
"""

from playwright.sync_api import sync_playwright
from pathlib import Path
from datetime import datetime

def capture_screenshot(url: str, evidence_dir: Path, label: str):
    """
    Captures full-page screenshot of URL
    Returns screenshot file path
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    safe_label = label.replace(" ", "_").replace("/", "_")
    screenshot_path = evidence_dir / f"{safe_label}_{ts}.png"

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        try:
            page.goto(url, wait_until="networkidle", timeout=30000)
            page.screenshot(path=str(screenshot_path), full_page=True)
        finally:
            browser.close()

    return str(screenshot_path)
