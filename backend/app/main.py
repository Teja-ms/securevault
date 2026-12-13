"""SecureVault API entry point."""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import config
from .database import Base, engine
from .routers import activity_log, auth, security_audit, vault


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)  # creates tables on first start
    yield


app = FastAPI(title="SecureVault API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(vault.router)
app.include_router(security_audit.router)
app.include_router(activity_log.router)


@app.get("/health")
def health():
    """Liveness check used to confirm the deployment works."""
    return {"status": "ok", "service": "securevault"}
