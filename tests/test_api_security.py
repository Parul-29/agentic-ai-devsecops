import unittest
from unittest.mock import patch

import httpx

from app.config import settings
from app.main import app
from app import main
from app.storage import InMemoryScanStore


class ApiSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.old_key = settings.api_key
        self.original_store = main.scan_store
        settings.api_key = "test-secret"
        main.scan_store = InMemoryScanStore()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")

    async def asyncTearDown(self):
        await self.client.aclose()
        settings.api_key = self.old_key
        main.scan_store = self.original_store

    async def test_protected_get_endpoints_reject_missing_key(self):
        for path in ("/api/v1/scans/example", "/api/v1/review-queue"):
            response = await self.client.get(path)
            self.assertEqual(response.status_code, 401)

    async def test_scan_rejects_missing_or_wrong_key(self):
        body = {"repository": "example/repo"}
        for headers in ({}, {"X-API-Key": "wrong"}):
            response = await self.client.post("/api/v1/scans", json=body, headers=headers)
            self.assertEqual(response.status_code, 401)

    async def test_scan_accepts_matching_key(self):
        with patch("app.main.orchestrator.run_scan", return_value=None) as run_scan:
            from app.models import ScanResponse, ScanRequest, ScanStatus

            run_scan.return_value = ScanResponse(
                scan_id="test", status=ScanStatus.completed,
                request=ScanRequest(repository="example/repo"),
            )
            response = await self.client.post(
                "/api/v1/scans", json={"repository": "example/repo"},
                headers={"X-API-Key": "test-secret"},
            )
        self.assertEqual(response.status_code, 200)

    async def test_scan_rejects_oversized_body(self):
        old_limit = settings.max_scan_request_bytes
        settings.max_scan_request_bytes = 20
        try:
            response = await self.client.post(
                "/api/v1/scans", content=b"{" + b" " * 30 + b"}",
                headers={"X-API-Key": "test-secret", "Content-Type": "application/json"},
            )
            self.assertEqual(response.status_code, 413)
        finally:
            settings.max_scan_request_bytes = old_limit
