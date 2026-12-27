FROM python:3.13-slim

WORKDIR /opt/gateaegis-operator
COPY pyproject.toml requirements.txt ./
COPY gateaegis_operator ./gateaegis_operator
RUN pip install --no-cache-dir . \
    && useradd --uid 65532 --system --no-create-home operator

USER 65532:65532
ENTRYPOINT ["gateaegis-operator"]
