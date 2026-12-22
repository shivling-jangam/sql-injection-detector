from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_sample_log_renders_and_saves():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception and [m.value for m in at.metric] == ["21", "13", "2", "0"]
    at.button[0].click().run()
    assert not at.exception and "Saved as run 1" in at.success[0].value


def test_payload_tab_flags_and_clean():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.text_input[0].set_value("1 UNION SELECT 1").run()
    assert not at.exception and "Flagged (high)" in at.error[0].value
    at.text_input[0].set_value("hello").run()
    assert not at.exception and any("does not prove" in s.value for s in at.success)
