FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY native ./native
COPY examples ./examples
RUN pip install --no-cache-dir .
EXPOSE 9108 8088
ENV AL3X38_GUARD_HOME=/var/lib/al3x38-intent-guard
CMD ["al3x38-guard", "daemon"]
