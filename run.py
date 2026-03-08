"""
run.py — Convenience script to start the SENTINEL-CL FastAPI server.

Usage:
    python run.py [--host HOST] [--port PORT] [--reload]

Or simply:
    uvicorn backend.main:app --reload
"""

import argparse
import os

import uvicorn
from dotenv import load_dotenv

load_dotenv()   # load .env if present


def main():
    parser = argparse.ArgumentParser(description="SENTINEL-CL Backend Server")
    parser.add_argument("--host",   default=os.getenv("HOST",  "127.0.0.1"))
    parser.add_argument("--port",   default=int(os.getenv("PORT", "8000")), type=int)
    parser.add_argument("--reload", action="store_true",
                        help="Enable auto-reload (development only)")
    parser.add_argument("--workers", default=1, type=int,
                        help="Number of worker processes (use 1 with --reload)")
    args = parser.parse_args()

    print(f"\n  🔬 SENTINEL-CL Backend")
    print(f"  → http://{args.host}:{args.port}")
    print(f"  → API docs: http://{args.host}:{args.port}/api/docs\n")

    uvicorn.run(
        "backend.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=1 if args.reload else args.workers,
        log_level="info",
    )


if __name__ == "__main__":
    main()
