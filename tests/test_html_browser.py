"""Проверка HTML-отчёта в настоящем браузере (Playwright + Chromium).

Пропускается, если Playwright не установлен: pip install playwright && playwright install chromium
"""
import pytest

from nginx_conf_doctor.engine import run
from nginx_conf_doctor.parser import load
from nginx_conf_doctor.report import render

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # браузер не скачан
            pytest.skip(f"Chromium недоступен: {exc}")
        yield b
        b.close()


@pytest.fixture
def page(browser, demo_dir, tmp_path):
    report = run(load(str(demo_dir / "before" / "nginx.conf")))
    path = tmp_path / "report.html"
    path.write_text(render(report, "html"), encoding="utf-8")
    pg = browser.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto(path.as_uri())
    pg.errors = errors
    pg.total = len(report.findings)
    yield pg
    assert errors == [], errors
    pg.close()


def cards(pg):
    return pg.locator("#list article.card").count()


def test_initial_render(page):
    assert cards(page) == page.total
    assert page.locator("#score svg text").text_content() == "0"
    assert "8 ошибок" in page.locator("#sevchips").inner_text()


def test_severity_chip_filter(page):
    page.click(".chip.info")
    page.click(".chip.warning")
    assert cards(page) == 8
    assert page.locator(".chip.info").get_attribute("aria-pressed") == "false"


def test_category_and_search(page):
    page.click('.cat[data-cat="tls"]')
    tls = cards(page)
    assert 0 < tls < page.total
    page.click('.cat[data-cat="tls"]')
    page.fill("#q", "alias")
    assert cards(page) == 1
    page.fill("#q", "ничего-такого-нет")
    assert "Нет находок" in page.locator("#list").inner_text()


def test_group_by_rule(page):
    page.select_option("#group", "rule")
    assert page.locator("#list h2.group-title").count() >= 30


def test_open_file_from_finding(page):
    page.locator("#list a.loc").first.click()
    assert page.locator("#tab-files").is_visible()
    assert page.locator("#src .ln.target").count() == 1
    assert page.locator("#src .note").count() >= 1


def test_map_and_rules_tabs(page):
    page.click('#tabs button[data-tab="map"]')
    assert page.locator("#servers .srv").count() == 3
    assert "shop_app" in page.locator("#ups").inner_text()
    page.click('#tabs button[data-tab="rules"]')
    assert page.locator("#rules tbody tr").count() == 35


def test_theme_toggle(page):
    page.click("#theme")
    assert page.evaluate("document.documentElement.dataset.theme") in ("dark", "light")
