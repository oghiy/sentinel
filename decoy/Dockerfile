FROM python:3.12-slim
RUN useradd -r -u 10001 decoy && mkdir -p /data && chown decoy /data
WORKDIR /app
COPY decoy.py .
USER decoy
ENV PYTHONUNBUFFERED=1
CMD ["python", "decoy.py"]
