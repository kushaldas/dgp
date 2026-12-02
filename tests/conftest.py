"""Fixtures use the Compose service and real PostgreSQL, never a host process."""

import os
import sys
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest

# Every test module can run on its own, without another module changing sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))


def pytest_addoption(parser):
    parser.addoption("--ui-only", action="store_true", help="Run all tests using a browser or page fixture")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--ui-only"):
        selected = [item for item in items if "browser" in item.fixturenames or "page" in item.fixturenames]
        deselected = [item for item in items if item not in selected]
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected


@pytest.fixture(scope="session")
def migration_count():
    """Every checked-in schema migration must be registered and applied."""
    return len(list(Path("/tests/migrations").glob("*.sql")))


@pytest.fixture(scope="session")
def base_url():
    """Use the TLS name included in the container's generated certificate."""
    return os.environ["DGP_TEST_URL"]


@pytest.fixture(scope="session")
def token():
    """Read an isolated test credential without putting it into test output."""
    return Path("/run/dgp/bootstrap-token").read_text().strip()


@pytest.fixture
def api(playwright, base_url, token):
    """Create a fresh authenticated context with normal certificate verification."""
    context = playwright.request.new_context(
        base_url=base_url,
        extra_http_headers={"Authorization": f"Bearer {token}"},
    )
    yield context
    context.dispose()


@pytest.fixture
def anonymous(playwright, base_url):
    """Keep unauthenticated requests isolated from operator cookies and headers."""
    context = playwright.request.new_context(base_url=base_url)
    yield context
    context.dispose()


@pytest.fixture
def db():
    """Inspect database invariants over verified TLS, using the test volume only."""
    with psycopg.connect(
        host="db", dbname="dgp", user="dgp",
        password=Path("/run/dgp/db-password").read_text().strip(),
        sslmode="verify-full", sslrootcert="/run/dgp/ca.crt",
        autocommit=True,
    ) as connection:
        yield connection


@pytest.fixture
def person_data():
    """Distinct names keep tests independent without deleting audit history."""
    return {
        "name": f"person_{uuid4().hex}",
        "display_name": "Test Person",
        "legal_name": "Private Legal Name",
        "mail": ["primary@example.com", "alias@example.net"],
    }


@pytest.fixture
def person(api, person_data):
    """Create a real persisted person through the public HTTP contract."""
    response = api.post("/api/v1/persons", data=person_data)
    assert response.status == 201
    return response.json()
