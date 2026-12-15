"""ASGI entry point: `uvicorn app.server:app`."""

from app.main import create_app

app = create_app()
