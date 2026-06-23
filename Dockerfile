FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    DATA_DIR=/data \
    COOKIE_SECURE=1

WORKDIR /app

RUN groupadd --system --gid 10001 imagegram \
    && useradd --system --uid 10001 --gid imagegram --create-home imagegram \
    && mkdir -p /data \
    && chown -R imagegram:imagegram /app /data

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=imagegram:imagegram . /app

USER imagegram
VOLUME ["/data"]

EXPOSE 8000
CMD ["python", "app.py"]
