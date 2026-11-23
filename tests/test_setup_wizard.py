"""Setup wizard: delegation links, backup scopes, long-running operations (2026-11-22)."""
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest

from gws_auditor.constants import (
    BACKUP_READ_SCOPES, BACKUP_RESTORE_SCOPES, SCOPES, SERVICE_ACCOUNT_SCOPES, dwd_scopes,
)
from gws_auditor.setup import SetupError, SetupWizard


def _link_scopes(url):
    return parse_qs(urlparse(url).query)["clientScopeToAdd"][0].split(",")


def test_dwd_link_always_carries_the_full_list():
    w = SetupWizard(non_interactive=True)
    w._client_id = "123"
    assert _link_scopes(w._dwd_url()) == SCOPES + SERVICE_ACCOUNT_SCOPES


def test_fix_link_after_failed_scopes_is_the_full_list(tmp_path, monkeypatch, capsys):
    """The old fix link held only the failing scopes and, with overwriteClientId, removed the rest."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("auth:\n  subject: a@x.com\n")
    w = SetupWizard(subject="a@x.com", non_interactive=True)
    w._sa_key_path, w._client_id = "k.json", "123"
    monkeypatch.setattr(SetupWizard, "_verify_dwd_scopes",
                        staticmethod(lambda k, s, scopes: [(sc, sc != scopes[0]) for sc in scopes]))
    monkeypatch.setattr("gws_auditor.auth.AuthManager", lambda cfg: MagicMock(validate_access=lambda: []))
    w._step_validate()
    out = capsys.readouterr().out.replace("\n", "")
    assert "overwriteClientId=true" in out
    assert all(sc in out for sc in SCOPES + SERVICE_ACCOUNT_SCOPES)


def test_backup_and_restore_flags_extend_scopes_and_apis():
    b = SetupWizard(non_interactive=True, with_backup=True)
    assert set(BACKUP_READ_SCOPES) <= set(b._scopes) and "people.googleapis.com" in b._apis
    assert not set(BACKUP_RESTORE_SCOPES) - set(SCOPES) <= set(b._scopes)
    r = SetupWizard(non_interactive=True, with_restore=True)
    assert r.with_backup and set(BACKUP_RESTORE_SCOPES) <= set(r._scopes)
    assert len(r._scopes) == len(set(r._scopes)) == len(dwd_scopes(restore=True))


def test_wait_operation_polls_until_done_and_reports_errors(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = iter([{"done": False}, {"done": True}])
    get = MagicMock(side_effect=lambda name: MagicMock(execute=lambda: next(calls)))
    SetupWizard._wait_operation(get, "operations/1", "Enabling APIs")
    assert get.call_count == 2
    failed = MagicMock(side_effect=lambda name: MagicMock(execute=lambda: {"done": True, "error": {"message": "boom"}}))
    with pytest.raises(SetupError, match="boom"):
        SetupWizard._wait_operation(failed, "operations/2", "Project creation")


def test_iam_api_is_enabled_for_service_account_creation():
    from gws_auditor.constants import REQUIRED_GCP_APIS
    assert "iam.googleapis.com" in REQUIRED_GCP_APIS
