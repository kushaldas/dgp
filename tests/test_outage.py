"""Run only while the isolated Compose database has deliberately been stopped."""


def test_readiness_and_directory_fail_closed(api, anonymous):
    """An actual outage produces 503, not healthy status or database diagnostics."""
    response = anonymous.get("/status")
    assert response.status == 503
    assert response.json() is False
    response = api.get("/api/v1/persons")
    assert response.status == 503
    assert response.json() == {"error": "directory temporarily unavailable"}
