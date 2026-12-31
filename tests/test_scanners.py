import unittest

from app.agents.compliance import ComplianceCheckerAgent
from app.agents.misconfiguration import MisconfigurationScannerAgent
from app.agents.vulnerability import VulnerabilityScannerAgent
from app.models import ScanRequest


class ScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_vulnerability_scanner_flags_eval_but_not_literal_eval(self):
        request = ScanRequest(repository="example/repo", source_snapshot={
            "app.py": "import ast\nsafe = ast.literal_eval(value)\nunsafe = eval(value)\n"
        })
        findings = await VulnerabilityScannerAgent().scan(request)
        self.assertEqual([item.line for item in findings], [3])

    async def test_misconfiguration_scanner_flags_public_bucket_acl(self):
        request = ScanRequest(repository="example/repo", source_snapshot={
            "main.tf": 'resource "aws_s3_bucket_acl" "x" { acl = "public-read" }'
        })
        findings = await MisconfigurationScannerAgent().scan(request)
        self.assertEqual([item.control for item in findings], ["AWS.S3.1"])

    async def test_compliance_scanner_flags_missing_workflow_permissions(self):
        request = ScanRequest(repository="example/repo", source_snapshot={
            ".github/workflows/ci.yml": "name: CI\non: push\n"
        })
        findings = await ComplianceCheckerAgent().scan(request)
        self.assertTrue(any(item.control == "GHA.PERM.1" for item in findings))

    async def test_ai_agent_receiving_comment_with_write_access_is_flagged(self):
        request = ScanRequest(repository="example/repo", source_snapshot={
            ".github/workflows/agent.yml": (
                "permissions:\n  issues: write\njobs:\n  agent:\n    steps:\n"
                "      - name: AI agent\n        run: agent --prompt '${{ github.event.comment.body }}'\n"
            )
        })
        findings = await MisconfigurationScannerAgent().scan(request)
        self.assertTrue(any(item.control == "GHA.AI.1" for item in findings))

    async def test_ai_agent_with_untrusted_comment_but_no_privilege_is_safe(self):
        request = ScanRequest(repository="example/repo", source_snapshot={
            ".github/workflows/agent.yml": (
                "permissions:\n  contents: read\njobs:\n  agent:\n    steps:\n"
                "      - name: AI agent\n        run: agent --prompt '${{ github.event.comment.body }}'\n"
            )
        })
        findings = await MisconfigurationScannerAgent().scan(request)
        self.assertFalse(any(item.control == "GHA.AI.1" for item in findings))
