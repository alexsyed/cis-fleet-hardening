FROM python:3.12-slim
RUN useradd --create-home --uid 10001 fleet
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY policy ./policy
RUN pip install --no-cache-dir .
USER fleet
ENV FLEET_POLICY=/app/policy \
    FLEET_SNAPSHOTS=/data/snapshots \
    FLEET_STATE=/data/fleet-state.json
VOLUME ["/data"]
EXPOSE 8795
CMD ["fleetaudit", "serve", "--host", "0.0.0.0", "--port", "8795"]
