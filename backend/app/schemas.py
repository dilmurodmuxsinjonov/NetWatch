"""Pydantic V2 schemas for NetWatch phishing detection API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="URL to inspect for phishing risk")


class BatchPredictRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=50, description="List of URLs to inspect")


class SignalItem(BaseModel):
    severity: Literal["high", "medium", "low"]
    uz: str
    en: str


class PredictResponse(BaseModel):
    url: str
    is_phishing: bool
    risk_score: float = Field(..., ge=0.0, le=1.0)
    risk_level: Literal["safe", "suspicious", "phishing"]
    reasons: list[SignalItem]
    model_name: str
    latency_ms: float


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    model_loaded: bool
    model_name: str
    feature_count: int
