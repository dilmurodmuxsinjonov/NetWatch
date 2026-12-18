"""Standalone entry point for packaging NetWatch FastAPI server into an executable."""

from __future__ import annotations

import os
import sys

import uvicorn

from backend.app.main import app


def main() -> None:
    host = os.environ.get("NETWATCH_HOST", "127.0.0.1")
    port = int(os.environ.get("NETWATCH_PORT", "8000"))

    print("============================================================")
    print("  NetWatch — Real-time Phishing Detection ML Server")
    print(f"  API:  http://{host}:{port}")
    print(f"  Docs: http://{host}:{port}/docs")
    print("  To'xtatish uchun / Press Ctrl+C to stop.")
    print("============================================================")
    sys.stdout.flush()

    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
