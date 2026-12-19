import re
from pathlib import Path

import guardbee as gb


def test_readme_quickstart_runs(monkeypatch, capsys):
    monkeypatch.setenv("GUARDBEE_SECRET", "readme-test-secret-0123456789abcdef-xyz")
    gb.configure()
    text = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    code = re.search(r"```python\n(.*?)```", text, re.S).group(1)
    exec(compile(code, "README.md", "exec"), {})
    out = capsys.readouterr().out
    assert "42.00 EUR" in out and "blocked:" in out
