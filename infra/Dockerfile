FROM python:3.11-slim
RUN pip install --no-cache-dir "psycopg[binary]>=3.2,<4" \
    && useradd --no-create-home --uid 10331 zta
WORKDIR /lab
COPY laboratorio.py .
USER zta
