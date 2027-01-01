import subprocess

import pytest

from app.services import mail


def test_enable_dkim_loads_the_key_into_the_running_server(monkeypatch, tmp_path):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(mail.subprocess, "run", run)
    monkeypatch.setattr(mail, "load_features", lambda: {"mail": True})
    monkeypatch.setattr(mail, "_mail_container", lambda: "mail")
    monkeypatch.setattr(mail, "mail_config_dir", lambda: tmp_path)
    mail.enable_dkim("example.com")
    assert "supervisorctl restart opendkim" in calls[-1]


def test_load_failure_is_reported(monkeypatch):
    monkeypatch.setattr(
        mail.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")
    )
    monkeypatch.setattr(mail, "_mail_container", lambda: "mail")
    with pytest.raises(RuntimeError, match="boom"):
        mail.load_dkim_keys()
