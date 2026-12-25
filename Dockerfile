# syntax=docker/dockerfile:1

# OpenSSH's own client does the SSH (ADR 0031): Debian slim with openssh-client rather than distroless. The agent has
# no runtime dependencies: Node runs the TypeScript sources directly.
FROM ghcr.io/openasy/base-agent:0.1.0
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
  && rm -rf /var/lib/apt/lists/*
COPY package.json ./
COPY agent ./agent
# The CA, the fixed key and the agent's secret live sealed in /data; SSH keys for one connection in /tmp (tmpfs).
ENV INFRA_AGENT_STATE=/data/agent.state
VOLUME /data
EXPOSE 9100
USER node
