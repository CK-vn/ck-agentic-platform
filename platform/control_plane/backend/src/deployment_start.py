"""Construct the PostgreSQL URL from ECS-injected secrets before importing the app."""
import os
from urllib.parse import quote

if __name__ == "__main__":
    password = quote(os.environ.pop("DB_PASSWORD"), safe="")
    username = quote(os.environ.pop("DB_USERNAME"), safe="")
    host = os.environ.pop("DB_HOST")
    os.environ["DATABASE_URL"] = f"postgresql+psycopg2://{username}:{password}@{host}:5432/controlplane?sslmode=require"
    os.execvp("uvicorn", ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"])
