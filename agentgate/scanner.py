from dataclasses import asdict, dataclass
from pathlib import Path
import re


@dataclass
class Finding:
    workflow: str
    line: int
    risk: str
    evidence: str
    suggestion: str


UNTRUSTED = re.compile(
    r"github\.event\.(?:issue\.(?:title|body)|comment\.body|pull_request\.(?:title|body))",
    re.IGNORECASE,
)
AGENT = re.compile(r"(?:claude|codex|gemini|aider|agent|llm|openai)", re.IGNORECASE)
WRITE = re.compile(r"(?im)^\s*(?:contents|issues|pull-requests|actions|packages):\s*write\b|^\s*write-all\s*$")
SECRET = re.compile(r"\bsecrets\.[A-Za-z_][A-Za-z0-9_]*")


def scan_text(workflow: str, text: str) -> list[Finding]:
    """Match source and agent within one step, with capability in that step or its job."""
    lines = text.splitlines()
    step_starts = [
        index for index, line in enumerate(lines)
        if re.match(r"^\s+-\s+", line)
    ]
    findings = []
    for position, start in enumerate(step_starts):
        end = step_starts[position + 1] if position + 1 < len(step_starts) else len(lines)
        block = "\n".join(lines[start:end])
        source = UNTRUSTED.search(block)
        if not source or not AGENT.search(block):
            continue

        step_indent = len(lines[start]) - len(lines[start].lstrip())
        # Job-level permissions and env values are less indented than step fields.
        job_start = start
        for index in range(start - 1, -1, -1):
            if re.match(r"^\s{2}[A-Za-z0-9_-]+:\s*$", lines[index]):
                job_start = index
                break
        job_block = "\n".join(lines[job_start:start])
        step_capability = bool(WRITE.search(block) or SECRET.search(block))
        job_capability = bool(WRITE.search(job_block) or SECRET.search(job_block))
        if not (step_capability or job_capability):
            continue

        line = start + block.count("\n", 0, source.start()) + 1
        findings.append(Finding(
            workflow=workflow,
            line=line,
            risk="high",
            evidence=source.group(0),
            suggestion="Keep event text out of privileged agent prompts; remove secrets/write access or isolate the agent in a read-only job.",
        ))
    return findings


def scan_repo(root: Path) -> list[Finding]:
    workflow_dir = root / ".github" / "workflows"
    findings = []
    if not workflow_dir.is_dir():
        return findings
    for path in sorted((*workflow_dir.glob("*.yml"), *workflow_dir.glob("*.yaml"))):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        findings.extend(scan_text(path.relative_to(root).as_posix(), text))
    return findings


def finding_dict(finding: Finding) -> dict:
    return asdict(finding)
