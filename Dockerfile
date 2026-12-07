FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home --uid 10001 webtester \
    && mkdir /data && chown webtester:webtester /data
COPY --chown=webtester:webtester . .
USER webtester

# Scan history lives on a volume so it survives container restarts.
ENV WEBTESTER_DB=/data/webtester.db
VOLUME /data

# The app must listen on all interfaces *inside* the container, but anyone who can
# reach the port can make it scan any public host: publish it to localhost only, e.g.
#   docker run -p 127.0.0.1:5000:5000 -v webtester-data:/data webtester
# and/or restrict targets with -e WEBTESTER_ALLOWED_TARGETS=example.com,*.example.com
# Internal / loopback targets are refused unless -e WEBTESTER_ALLOW_PRIVATE=1 is set.
ENV WEBTESTER_HOST=0.0.0.0 \
    WEBTESTER_PORT=5000
EXPOSE 5000

# WebInterface serves the app with Waitress (a production WSGI server), not Flask's dev server.
CMD ["python", "WebInterface"]
