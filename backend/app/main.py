import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from app.api import auth, dashboard, evidence, hybrid_retrieval, investigations, retrieval, semantic_search, vector_index
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.database import engine
from app.db_migrations import check_schema_is_current

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail fast (without touching data) if migrations haven't been applied.
    check_schema_is_current(engine)
    settings.upload_path.mkdir(parents=True, exist_ok=True)
    logger.info("VeriTrace API started (environment=%s)", settings.environment)
    yield


app = FastAPI(
    title=settings.app_name,
    description="Verifiable Multi-Agent GraphRAG Framework for Explainable Digital Forensic Triage - Phase 1 API",
    version="0.1.0",
    lifespan=lifespan,
    # Interactive docs are disabled in production.
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
)

class RequestIDMiddleware(BaseHTTPMiddleware):
    """Assigns every request a request ID (echoed back as `X-Request-ID`, and
    included in structured error bodies) so a client-reported problem can be
    traced to a specific server-side log line. Also the last line of defense
    against leaking internals: any exception that escapes a route handler is
    caught here, logged in full server-side, and turned into a generic 500
    with no stack trace or exception message sent to the client."""

    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unhandled exception while processing request (request_id=%s)", request_id)
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": {
                        "code": "internal_error",
                        "message": "An unexpected error occurred",
                        "request_id": request_id,
                    }
                },
            )
        response.headers["X-Request-ID"] = request_id
        return response


app.add_middleware(RequestIDMiddleware)

# Explicit origins only (CORS_ORIGINS). Auth uses a Bearer header, not cookies,
# so credentialed CORS is not needed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Keeps FastAPI's normal `detail` contract but adds the request ID and a
    stable `error.code`, and guarantees no HTTPException ever leaks anything
    beyond the message the route handler explicitly chose to raise."""
    request_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "request_id": request_id},
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Structured 422s: field-level validation errors without ever echoing
    internal state or a stack trace."""
    request_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": jsonable_encoder(exc.errors()), "request_id": request_id},
    )


@app.get("/")
def root():
    return {"service": settings.app_name, "status": "ok"}


@app.get("/health")
def health():
    return {"status": "healthy"}


app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(investigations.router, prefix=settings.api_prefix)
app.include_router(evidence.router, prefix=settings.api_prefix)
app.include_router(dashboard.router, prefix=settings.api_prefix)
app.include_router(vector_index.router, prefix=settings.api_prefix)
app.include_router(semantic_search.router, prefix=settings.api_prefix)
app.include_router(hybrid_retrieval.router, prefix=settings.api_prefix)
app.include_router(retrieval.router, prefix=settings.api_prefix)
