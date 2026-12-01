"""Executed separately after Compose restarts the running application."""


def test_persistence_after_restart(api, db, migration_count):
    """Startup keeps the same schema and persisted directory instead of reseeding."""
    response = api.get("/api/v1/persons", params={"q": "restart_sentinel"})
    assert response.status == 200
    entries = response.json()["items"]
    assert len(entries) == 1
    assert entries[0]["display_name"] == "Survives restart"
    assert entries[0]["revision"] == 1
    assert db.execute("SELECT count(*) FROM seaql_migrations").fetchone()[0] == migration_count

    for name in ('admin', 'idm_admin'):
        import hashlib
        from uuid import UUID
        identifier = str(UUID(hashlib.md5(('dgp:person:' + name).encode()).hexdigest()))
        builtin = api.get('/api/v1/persons/' + identifier)
        assert builtin.status == 200 and builtin.json()['builtin']
        assert builtin.json()['name'] == name
