FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY data ./data
RUN pip install --no-cache-dir .

ENV AGENTGATE_AUDIT_PATH=/app/data/audit.jsonl
EXPOSE 8000
CMD ["agentgate", "serve", "--host", "0.0.0.0", "--port", "8000"]
