from fastapi.testclient import TestClient

from app.main import app
from app.models import ActionRoute, AgentResult, Finding, FindingCategory, ScanRequest, Severity
from app.orchestrator import Orchestrator

client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_orchestrator_dedupes_findings_by_highest_confidence() -> None:
    orchestrator = Orchestrator()
    request = ScanRequest(repository="demo/repo", branch="main", changed_files=["app/main.py"])

    lower_confidence = Finding(
        agent="demo",
        category=FindingCategory.vulnerability,
        title="Hardcoded secret",
        description="A secret appears in source code",
        severity=Severity.high,
        recommendation="Move the secret to a secure secret store",
        confidence=0.55,
        risk_score=65,
        route=ActionRoute.backlog,
    )
    higher_confidence = Finding(
        agent="demo",
        category=FindingCategory.vulnerability,
        title="Hardcoded secret",
        description="A secret appears in source code",
        severity=Severity.high,
        recommendation="Move the secret to a secure secret store",
        confidence=0.95,
        risk_score=85,
        route=ActionRoute.human_review,
    )

    agent_results = [
        AgentResult(agent="demo-a", findings=[lower_confidence], errors=[], duration_ms=10),
        AgentResult(agent="demo-b", findings=[higher_confidence], errors=[], duration_ms=12),
    ]

    deduped = orchestrator._dedupe_findings(agent_results)

    assert len(deduped) == 1
    assert deduped[0].confidence == 0.95
    assert deduped[0].risk_score == 85
    assert deduped[0].route == ActionRoute.human_review
