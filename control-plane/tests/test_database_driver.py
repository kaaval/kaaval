"""Driver selection must not require a live PostgreSQL instance."""

from app import database


def test_plain_postgres_url_keeps_installed_driver():
    engine = database.create_db_engine("postgresql://user@localhost/db?sslmode=require")
    assert engine.dialect.driver == "psycopg2"
    assert engine.url.query["sslmode"] == "require"


def test_explicit_driver_and_other_dialects_are_preserved(monkeypatch):
    monkeypatch.setattr(database, "create_engine", lambda url, **kwargs: url)
    for url in ("postgresql+psycopg://localhost/db", "sqlite:///:memory:"):
        assert database.create_db_engine(url) == url
