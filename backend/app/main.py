from pydantic import BaseModel, Field
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import psycopg

from app.scanner import run_scan

app = FastAPI(title="Local Passive Vulnerability Scanner")

# Disable CORS. Do not remove this for full-stack development.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins
    allow_credentials=True,
    allow_methods=["*"],  # Allows all methods
    allow_headers=["*"],  # Allows all headers
)


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.post("/api/scan")
def scan_target(payload: ScanRequest):
    try:
        return run_scan(payload.url)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
