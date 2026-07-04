"""AegisGrid API — entry point.

Run:  uvicorn app.main:app --reload
Docs: http://localhost:8000/docs
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .routers.api import ALL_ROUTERS
from .worker import start_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    scheduler = start_scheduler()      # continuous monitoring engine
    yield
    scheduler.shutdown(wait=False)


app = FastAPI(title="AegisGrid — Security Posture Automation API",
              version="1.0.0", lifespan=lifespan)

app.add_middleware(CORSMiddleware,
                   allow_origins=["http://localhost:5173"],   # React dev server
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

for r in ALL_ROUTERS:
    app.include_router(r)


@app.get("/api/health")
def health():
    return {"status": "ok"}
