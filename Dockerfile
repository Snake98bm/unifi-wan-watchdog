# Pinned by digest: the same base image on every build. To take a newer one, pull python:3.13-alpine and put its
# digest here.
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
# Keep this label the same as app/version.py (tests/test_review_313.py checks it).
LABEL org.opencontainers.image.title="wan-watchdog" org.opencontainers.image.version="3.13"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
# openssh-client: port bounce; su-exec: the probe containers drop from root after their DHCP lease
RUN apk add --no-cache openssh-client su-exec && adduser -D -u 1000 app && mkdir /data && chown app:app /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ /app/
# app icon (favicon, bookmarks, phone home screens), drawn once here into /app/static/icons
RUN cd /app && python -c "import icon; icon.build()"
RUN chmod 755 /app/probe-entry.sh
USER app
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["python", "main.py"]
