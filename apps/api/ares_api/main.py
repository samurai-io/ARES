import asyncio
import logging
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import Response

from ares_api.cache import redis_client
from ares_api.capture_retention import run_capture_retention
from ares_api.database import engine
from ares_api.metrics import HTTP_REQUEST_DURATION, HTTP_REQUESTS, render_metrics
from ares_api.routes import router
from ares_api.scim import ScimError, scim_error_response
from ares_api.scim import router as scim_router
from ares_api.sensor import run_sensor_ingestion
from ares_api.settings import get_settings
from ares_api.zeek_ingestion import run_zeek_ingestion

settings = get_settings()
logging.basicConfig(level=logging.INFO, format="%(message)s")
structlog.configure(
    processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()]
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    sensor_task = asyncio.create_task(run_sensor_ingestion()) if settings.sensor_enabled else None
    zeek_task = asyncio.create_task(run_zeek_ingestion()) if settings.zeek_enabled else None
    capture_cleanup_task = (
        asyncio.create_task(run_capture_retention()) if settings.capture_enabled else None
    )
    try:
        yield
    finally:
        if sensor_task:
            sensor_task.cancel()
            await asyncio.gather(sensor_task, return_exceptions=True)
        if zeek_task:
            zeek_task.cancel()
            await asyncio.gather(zeek_task, return_exceptions=True)
        if capture_cleanup_task:
            capture_cleanup_task.cancel()
            await asyncio.gather(capture_cleanup_task, return_exceptions=True)
        redis_client.close()


app = FastAPI(
    title="ARES X API",
    version="0.2.0",
    description="Evidence-driven, policy-controlled security operations API",
    lifespan=lifespan,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
app.add_exception_handler(ScimError, scim_error_response)


@app.middleware("http")
async def record_http_metrics(request: Request, call_next):
    if request.url.path == "/metrics":
        return await call_next(request)
    import time

    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        HTTP_REQUESTS.labels(request.method, path, str(status_code)).inc()
        HTTP_REQUEST_DURATION.labels(request.method, path).observe(time.perf_counter() - started)


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics() -> Response:
    return Response(render_metrics(engine), media_type="text/plain; version=0.0.4; charset=utf-8")


app.include_router(router)
app.include_router(scim_router)
