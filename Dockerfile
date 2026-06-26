# Red Team Ops Platform — container image.
FROM python:3.12-slim

WORKDIR /app

# install deps first for layer caching
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# app code (backend + the served frontend)
COPY backend/ backend/
COPY frontend/ frontend/

WORKDIR /app/backend

# SQLite DB lives in ./data — mount it as a volume to persist (see compose)
EXPOSE 8077
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8077"]
