# A small reproducible image avoids the large Nixpacks/Railpack layers that
# stalled on the Railway registry image-push stage.
FROM python:3.12-slim-bookworm AS deps

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
    && pip check

# Execute all iCal security and date regression tests before production image can exist.
# This stage is never copied into the runtime except for its small success marker.
FROM deps AS verify
WORKDIR /app
COPY main.py ical_subscription.py ical_export.py /app/
COPY tests /app/tests/
RUN pip install --no-cache-dir 'httpx>=0.27,<1' \
    && python -m unittest discover -s tests -v \
    && python -m compileall -q main.py ical_subscription.py ical_export.py \
    && printf 'tested\n' > /verify-ok

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"
RUN groupadd --system --gid 10001 studytracker \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app studytracker
COPY --from=deps /opt/venv /opt/venv
COPY --from=verify /verify-ok /app/verify-ok
WORKDIR /app
COPY --chown=studytracker:studytracker main.py ical_subscription.py ical_export.py /app/
USER studytracker
EXPOSE 8080
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080}"]
