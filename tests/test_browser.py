import threading

import pytest

from playwright.sync_api import expect
from werkzeug.serving import make_server

from run import app


@pytest.fixture
def live_url():
    server = make_server(
        "127.0.0.1", 0, app, threaded=True
    )

    worker = threading.Thread(
        target=server.serve_forever,
        daemon=True
    )

    worker.start()

    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        worker.join(timeout=10)
        server.server_close()


def open_app(page, live_url):
    page.goto(live_url)

    expect(
        page.locator("#system-status")
    ).to_have_text(
        "System operational",
        timeout=15000
    )


def analyze(page, scenario, expected):
    page.locator('[data-page="lab"]').click()

    page.locator("#presets button").get_by_text(
        scenario, exact=True
    ).click()

    page.locator("#analyze-button").click()

    expect(
        page.locator(
            "#decision-result .decision-banner h2"
        )
    ).to_have_text(
        expected, timeout=15000
    )

    expect(
        page.locator("#analyze-button")
    ).to_be_enabled(timeout=15000)


def test_browser_homepage(page, live_url):
    open_app(page, live_url)

    expect(page.locator("#overview")).to_be_visible()
    expect(page.locator("#overview-metrics .metric")).to_have_count(4)


def test_browser_navigation(page, live_url):
    open_app(page, live_url)

    for section in [
        "lab", "audit", "learning",
        "models", "integrity", "overview"
    ]:
        page.locator(
            f'[data-page="{section}"]'
        ).click()

        expect(
            page.locator("#" + section)
        ).to_be_visible()


@pytest.mark.parametrize("scenario,decision", [
    ("Normal access", "APPROVE"),
    ("Missing telemetry", "REVIEW"),
    ("Source contradiction", "REVIEW"),
    ("Identity violation", "DENY"),
    ("High-risk attack", "DENY")
])
def test_browser_scenarios(
    page, live_url, scenario, decision
):
    open_app(page, live_url)
    analyze(page, scenario, decision)


def test_browser_evidence_graph(page, live_url):
    open_app(page, live_url)
    analyze(page, "Source contradiction", "REVIEW")

    graph = page.locator(
        "#decision-result .graph-container"
    )

    expect(
        graph.locator(".graph-node").first
    ).to_be_visible()

    graph.locator(".graph-node").first.click()

    expect(
        graph.locator(".graph-details")
    ).to_contain_text("relationships")


def test_browser_feedback(page, live_url):
    open_app(page, live_url)
    analyze(page, "Normal access", "APPROVE")

    page.locator(
        "#decision-result [data-feedback-for]"
    ).click()

    page.locator("#actual-outcome").select_option(
        "LEGITIMATE"
    )

    page.locator("#feedback-notes").fill(
        "Automated simulated outcome"
    )

    page.locator("#feedback-button").click()

    expect(
        page.locator("#feedback-result")
    ).to_contain_text(
        "OUTCOME_ALIGNED",
        timeout=15000
    )


def test_browser_integrity(page, live_url):
    open_app(page, live_url)
    analyze(page, "Normal access", "APPROVE")

    page.locator('[data-page="integrity"]').click()
    page.locator("#verify-button").click()

    expect(
        page.locator("#integrity-result")
    ).to_contain_text("CHAIN VALID")

    with page.expect_download() as download_info:
        page.locator("#checkpoint-download").click()

    download = download_info.value

    page.locator("#checkpoint-file").set_input_files(
        download.path()
    )

    page.locator("#verify-checkpoint").click()

    expect(
        page.locator("#checkpoint-result")
    ).to_contain_text("CHAIN VALID")
