"""Tests for the Drive API client."""

from unittest.mock import MagicMock

from gws_auditor.api.drive import SHARED_DRIVE_FIELDS, DriveClient


def test_list_shared_drives_requests_restrictions():
    """drives.list returns only kind/id/name without a field mask, which made ADD-35 flag every drive."""
    client = DriveClient(MagicMock())
    service = MagicMock()
    client._service = service
    service.drives().list.return_value.execute.return_value = {
        "drives": [{"kind": "drive#drive", "id": "0A1", "name": "Finance",
                    "restrictions": {"domainUsersOnly": True, "driveMembersOnly": True}}]}

    drives = client.list_shared_drives("my_customer")

    kwargs = service.drives().list.call_args.kwargs
    assert kwargs["useDomainAdminAccess"] is True
    assert kwargs["fields"] == SHARED_DRIVE_FIELDS
    assert "nextPageToken" in SHARED_DRIVE_FIELDS and "restrictions" in SHARED_DRIVE_FIELDS
    assert drives[0]["restrictions"]["domainUsersOnly"] is True
