"""
Entry point for NovaCore FastAPI backend.
Run with: python run.py  (or)  python backend/run.py
"""
import uvicorn
from config import config

if __name__ == "__main__":
    uvicorn.run(
        "app:app",
        host=config.FASTAPI_HOST,
        port=config.FASTAPI_PORT,
        reload=config.FASTAPI_DEBUG,
    )
