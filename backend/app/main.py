from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

# Load .env from the backend root directory (one level above app/)
load_dotenv(Path(__file__).parent.parent / ".env")

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.llm import close_http_client
from app.routes import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Init SQLite DB
    from app.db import init_db
    init_db()
    # Preload scenario data on startup so first request is fast
    from app.data.loader import load_all_scenarios, load_threat_intel
    load_all_scenarios()
    load_threat_intel()
    # Load skill playbooks so first investigation doesn't pay the file I/O cost
    from app.skills.skill import SkillRegistry
    SkillRegistry.load()
    yield
    await close_http_client()


app = FastAPI(
    title="SOC-Explain API",
    description="AI-powered SOC alert triage assistant with explainability.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow the Vercel frontend and local dev
_allowed_origins = [
    "http://localhost:5173",   # Vite dev server
    "http://localhost:3000",
    "https://socexplain.vercel.app",
]
_extra = os.getenv("CORS_ORIGINS", "")
if _extra:
    _allowed_origins.extend(o.strip() for o in _extra.split(",") if o.strip())

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "SOC-Explain"}
