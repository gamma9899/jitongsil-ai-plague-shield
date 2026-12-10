# Stage 1: Build vaccine-style React + Tailwind dashboard
FROM node:22-alpine AS dashboard-builder
WORKDIR /build/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --silent
COPY dashboard/ ./
RUN npm run build

# Stage 2: FastAPI core-agents + static dashboard + docker CLI for local sandbox orchestration
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/core-agents:/app/endpoint-daemon

WORKDIR /app

# Static Docker CLI only (used strictly to coordinate local sme-sandbox-net containers)
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared/ /app/shared/
COPY core-agents/ /app/core-agents/
COPY endpoint-daemon/ /app/endpoint-daemon/
COPY --from=dashboard-builder /build/dashboard/dist /app/dashboard/dist

RUN mkdir -p /app/sandbox

EXPOSE 8000

CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
