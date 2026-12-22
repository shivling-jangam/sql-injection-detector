import pytest


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLI_DB_PATH", str(tmp_path / "test.db"))
