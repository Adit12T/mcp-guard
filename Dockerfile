FROM python:3.12-slim

RUN useradd --create-home --uid 10001 guard
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY mcp_guard ./mcp_guard
RUN pip install --no-cache-dir . && rm -rf /root/.cache

# Mount the policy (read-only) and a writable folder for the lockfile and audit log at /config.
USER guard
WORKDIR /config
EXPOSE 8090
ENTRYPOINT ["mcp-guard"]
CMD ["--policy", "/config/policy.yaml", "serve", "--host", "0.0.0.0", "--port", "8090"]
