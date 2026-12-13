from fastapi import FastAPI, Request
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from .db import Base, engine
from .limiter import limiter
from .routers import admin, auth, notes

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Login API", version="1.0")

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# No CORS middleware on purpose: the frontend talks to the API through the Vite proxy
# (same origin), so cross-origin requests from other websites are blocked by the browser.


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api"):
        # Strict CSP + no caching for API responses (Swagger /docs needs a looser policy)
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
    return response


for r in (auth.router, notes.router, admin.router):
    app.include_router(r, prefix="/api")


@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok"}
