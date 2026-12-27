FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
RUN chmod 644 app.py
RUN useradd -u 10001 app && mkdir -p /data /run/secrets && chown -R app:app /data /run/secrets
USER app
ENV DATA_DIR=/data MASTER_KEY_FILE=/run/secrets/master.key PORT=8210
EXPOSE 8210
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8210/healthz')"
CMD ["python","app.py"]
