"""
NodeScope - Local Node Inspection Interface
FastAPI backend with SSE progress and REST API
"""

from core.console import configure_unicode_output

configure_unicode_output()

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import os
import sys

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from routers.api import router as api_router
from routers.views import router as views_router

from contextlib import asynccontextmanager
from state import state
from core.local_access import LocalAccessMiddleware

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    yield
    # Shutdown
    print("[Web] Shutting down, cleaning up resources...")
    state.is_running = False
    if state.task is not None and not state.task.done():
        await state.task
    await state.checker.stop()

app = FastAPI(title="NodeScope", version="0.2.0", lifespan=lifespan)
app.add_middleware(LocalAccessMiddleware)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, error):
    # Pydantic's default error details include input values, possibly YAML/keys.
    return JSONResponse({"detail": "请求格式无效，请检查字段和数据长度"}, status_code=422)


@app.exception_handler(Exception)
async def unexpected_error(request, error):
    # Uvicorn still logs the original traceback; the browser gets a stable,
    # credential-free JSON error rather than an unparseable plain-text body.
    return JSONResponse(
        {"detail": "检测服务发生内部错误，请稍后重试或查看本地服务日志"},
        status_code=500,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )

from core.paths import bundle_root, runtime_root

# Mount supporting static files (compatible with PyInstaller frozen bundle)
static_dir = str(bundle_root() / "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

# Ensure writable exports directory next to runtime root
exports_dir = str(runtime_root() / "exports")
try:
    os.makedirs(exports_dir, exist_ok=True)
except OSError:
    pass
app.mount("/exports", StaticFiles(directory=exports_dir, check_dir=False), name="exports")

# Include Routers
app.include_router(views_router)
app.include_router(api_router)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8080)
