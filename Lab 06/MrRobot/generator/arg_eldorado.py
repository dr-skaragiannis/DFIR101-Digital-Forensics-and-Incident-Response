"""Text-only screenshot of a public page that names the real arcade used for the fsociety HQ exterior (ARG step)."""
from playwright.sync_api import sync_playwright

URL = "https://untappedcities.com/2017/10/19/10-nyc-film-locations-for-usa-networks-mr-robot/38/"
STRIP = """() => {
  document.querySelectorAll('img,figure,picture,iframe,video,svg,[class*=consent],[id*=consent],.fc-consent-root,[class*=ad-],[id*=ad-]').forEach(e => e.remove());
  document.body.style.overflow = 'auto';
}"""
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1300, "height": 650})
    pg.goto(URL, wait_until="domcontentloaded", timeout=60000)
    pg.wait_for_timeout(4000)
    pg.evaluate(STRIP)
    pg.wait_for_timeout(800)
    pg.get_by_text("Eldorado").first.scroll_into_view_if_needed()
    pg.evaluate("window.scrollBy(0, -220)")
    pg.wait_for_timeout(800)
    pg.screenshot(path="../screenshots/W05_untappedcities_eldorado_arcade.png")
    b.close()
print("ok")
