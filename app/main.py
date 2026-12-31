import secrets

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from app.config import settings
from app.models import ScanRequest, ScanResponse
from app.orchestrator import Orchestrator
from app.storage import scan_store

app = FastAPI(title=settings.app_name, version="1.0.0")
orchestrator = Orchestrator()


@app.middleware("http")
async def limit_scan_request_size(request: Request, call_next):
    if request.method == "POST" and request.url.path == f"{settings.api_prefix}/scans":
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > settings.max_scan_request_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        body = await request.body()
        if len(body) > settings.max_scan_request_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def require_api_key(request: Request) -> None:
    supplied_key = request.headers.get("X-API-Key", "")
    if not settings.api_key or not secrets.compare_digest(supplied_key, settings.api_key):
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post(f"{settings.api_prefix}/scans", response_model=ScanResponse)
async def create_scan(request: ScanRequest, _: None = Depends(require_api_key)) -> ScanResponse:
    scan = await orchestrator.run_scan(request)
    scan_store.save(scan)
    return scan


@app.get(f"{settings.api_prefix}/scans/{{scan_id}}", response_model=ScanResponse)
async def get_scan(scan_id: str, _: None = Depends(require_api_key)) -> ScanResponse:
    scan = scan_store.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.get(f"{settings.api_prefix}/review-queue", response_model=list[ScanResponse])
async def review_queue(_: None = Depends(require_api_key)) -> list[ScanResponse]:
    return scan_store.list_review_queue()


