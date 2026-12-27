FROM node:22-slim AS web
WORKDIR /web
COPY frontend/ .
RUN rm -rf node_modules && npm install && npm run build
FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi uvicorn sqlalchemy python-dotenv fpdf2
COPY backend/ backend/
COPY --from=web /web/dist frontend/dist
WORKDIR /app/backend
CMD uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}
