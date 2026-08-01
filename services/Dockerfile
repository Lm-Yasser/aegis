FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin app

WORKDIR /srv

RUN pip install --no-cache-dir fastapi==0.115.6 "uvicorn[standard]==0.34.0"

COPY upstream.py .

RUN chown -R app:app /srv
USER app

EXPOSE 9000

HEALTHCHECK --interval=15s --timeout=4s --start-period=6s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9000/__health').status==200 else 1)"

CMD ["uvicorn", "upstream:app", "--host", "0.0.0.0", "--port", "9000", "--log-level", "warning"]
