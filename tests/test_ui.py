"""Real Chromium smoke tests with a trusted development CA and no TLS bypass."""

from playwright.sync_api import expect


def test_simple_white_landing_page(page, base_url):
    """The public page is readable, responsive and honest about available features."""
    response = page.goto(base_url + "/ui")
    assert response.status == 200
    expect(page).to_have_title("DGP | Identity directory")
    expect(page.get_by_role("heading", name="A place for your identities.")).to_be_visible()
    assert page.locator("body").evaluate("node => getComputedStyle(node).backgroundColor") == "rgb(255, 255, 255)"
    page.set_viewport_size({"width": 375, "height": 812})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("link", name="Check service status").click()
    expect(page.locator("body")).to_contain_text("true")


def test_root_is_dgp(page, base_url):
    """Tunnelbana's custom index is branded for the embedding application."""
    page.goto(base_url)
    expect(page).to_have_title("DGP | Identity directory")


def test_status_is_public_and_not_cached(anonymous):
    """Health probes work without a directory credential."""
    response = anonymous.get("/status")
    assert response.status == 200 and response.json() is True
    assert response.headers["cache-control"] == "no-store"
