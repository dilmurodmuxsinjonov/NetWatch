"""FastAPI application for NetWatch real-time phishing URL detection."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.app.predictor import NetWatchPredictor
from backend.app.schemas import (
    BatchPredictRequest,
    HealthResponse,
    PredictRequest,
    PredictResponse,
)

predictor: NetWatchPredictor | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global predictor
    predictor = NetWatchPredictor()
    yield


app = FastAPI(
    title="NetWatch Phishing Detection API",
    description="Real-time Machine Learning API for detecting phishing URLs (Chrome Extension backend).",
    version="1.0.0",
    lifespan=lifespan,
)

# Allow Chrome Extension origins and local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _get_predictor() -> NetWatchPredictor:
    global predictor
    if predictor is None:
        predictor = NetWatchPredictor()
    return predictor


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    svc = _get_predictor()
    return HealthResponse(
        status="ok" if svc.model is not None else "degraded",
        model_loaded=svc.model is not None,
        model_name=svc.model_name,
        feature_count=len(svc.feature_names),
    )


@app.post("/api/v1/predict", response_model=PredictResponse, tags=["Detection"])
def predict_url(payload: PredictRequest) -> PredictResponse:
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=422, detail="URL cannot be empty.")
    result = _get_predictor().predict(url)
    return PredictResponse(**result)


@app.post("/api/v1/predict/batch", response_model=list[PredictResponse], tags=["Detection"])
def predict_batch(payload: BatchPredictRequest) -> list[PredictResponse]:
    svc = _get_predictor()
    return [PredictResponse(**svc.predict(u.strip())) for u in payload.urls if u.strip()]
