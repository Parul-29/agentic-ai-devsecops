import tempfile
import unittest
from pathlib import Path

from agentgate.scanner import scan_repo, scan_text


class AgentGateTests(unittest.TestCase):
    def test_flags_untrusted_comment_in_agent_shell_with_secret(self):
        workflow = """jobs:
  agent:
    steps:
      - name: Claude agent
        env:
          TOKEN: ${{ secrets.BOT_TOKEN }}
        run: claude -p '${{ github.event.comment.body }}'
"""
        findings = scan_text(".github/workflows/agent.yml", workflow)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 7)

    def test_ignores_read_only_agent_without_secret_or_write_access(self):
        workflow = """permissions:
  contents: read
jobs:
  agent:
    steps:
      - name: Codex agent
        run: codex --prompt '${{ github.event.pull_request.body }}'
"""
        self.assertEqual(scan_text("workflow.yml", workflow), [])

    def test_ignores_event_input_and_agent_in_different_steps(self):
        workflow = """jobs:
  agent:
    permissions:
      contents: write
    steps:
      - name: Read event text
        run: echo '${{ github.event.comment.body }}'
      - name: Claude agent
        env:
          TOKEN: ${{ secrets.BOT_TOKEN }}
        run: claude --prompt safe-input
"""
        self.assertEqual(scan_text("workflow.yml", workflow), [])

    def test_flags_same_step_when_job_has_write_permission(self):
        workflow = """jobs:
  agent:
    permissions:
      contents: write
    steps:
      - name: Codex agent
        run: codex --prompt '${{ github.event.issue.body }}'
"""
        self.assertEqual(len(scan_text("workflow.yml", workflow)), 1)

    def test_reads_workflow_files_from_repository(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".github" / "workflows"
            path.mkdir(parents=True)
            (path / "agent.yml").write_text(
                "name: bot\njobs:\n  x:\n    steps:\n      - name: AI agent\n"
                "        run: agent ${{ github.event.issue.body }}\n        env:\n"
                "          TOKEN: ${{ secrets.TOKEN }}\n",
                encoding="utf-8",
            )
            self.assertEqual(len(scan_repo(Path(temp_dir))), 1)
