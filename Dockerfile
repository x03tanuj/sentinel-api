# Production single-container Dockerfile for SentinelAPI (Frontend + Scanner Backend)
# Strictly excludes local vulnerable demo targets (target_api, sample_targets).

# Stage 1: Build React + Vite SPA assets
FROM node:20-alpine AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build


# Stage 2: Minimal Python runtime serving both compiled SPA (/) and FastAPI (/api)
FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    DATA_DIR=/tmp/sentinel-data \
    SENTINEL_STATIC_DIR=/app/static \
    PORT=8000

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY --from=frontend-builder /app/frontend/dist ./static

RUN chmod -R a+rX /app

EXPOSE 8000

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT','8000') + '/health', timeout=3)" || exit 1

CMD ["sh", "-c", "exec uvicorn app.prod_server:app --host 0.0.0.0 --port ${PORT:-8000}"]
