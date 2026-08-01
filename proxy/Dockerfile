FROM python:3.12-slim

# Run as a non-root user: the proxy is the only component exposed to the edge.
RUN useradd --create-home --shell /usr/sbin/nologin aegis

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY templates/ ./templates/
COPY policies/ ./policies/

RUN chown -R aegis:aegis /app
USER aegis

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=4s --start-period=8s --retries=3 \
  CMD python -c "import httpx,sys; sys.exit(0 if httpx.get('http://127.0.0.1:8080/_aegis/health').status_code==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--log-level", "warning"]
