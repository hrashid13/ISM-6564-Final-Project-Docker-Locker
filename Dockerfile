# Docker Locker in one image: Python and the project, Semgrep, the embedding model,
# the rule book, the sample code, the demo PR and the recorded model answers.
# Runs the demo, the red-team suite and the eval in replay mode: no API key, no Ollama,
# no network.
#
#   docker build -t docker-locker .
#   docker run -it --rm docker-locker                  # the demo (-it: the gates ask you questions)
#   docker run --rm docker-locker eval --compare       # any other command works the same way
#
# Versions match the development setup (Python 3.12, uv.lock, Semgrep 1.183.0), so the
# recorded answers in cache/llm replay exactly.

FROM python:3.12.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin

RUN pip install --no-cache-dir uv==0.12.10

# Semgrep gets its own environment: installed next to ChromaDB it breaks ChromaDB
# (they pin different OpenTelemetry versions). Same as `uv tool install semgrep` in the README.
RUN uv tool install semgrep==1.183.0 && semgrep --version

# Everything below runs as an ordinary user, not root.
RUN useradd --create-home --uid 1000 locker && mkdir /app && chown locker:locker /app
USER locker
WORKDIR /app

# Dependencies first, from the lock file, so a code change does not reinstall them.
COPY --chown=locker:locker pyproject.toml uv.lock ./
RUN uv sync --frozen --extra dev --no-install-project
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app/src"

# Pre-download the embedding model (all-MiniLM-L6-v2, ~80 MB) so the container never
# needs the network to search the rule book.
ENV ANONYMIZED_TELEMETRY=False
RUN python -c "from chromadb.utils.embedding_functions import DefaultEmbeddingFunction as E; E()(['warm up'])"

# The project: code, rule book, search index, sample code, demo PR, recorded answers, tests.
COPY --chown=locker:locker . .

# Recorded answers only. To call a model instead, pass -e LOCKER_LLM_MODE=record (or live)
# and an API key, or point LOCKER_BASE_URL at Ollama; see the README.
ENV LOCKER_LLM_MODE=replay

ENTRYPOINT ["python", "-m", "docker_locker"]
CMD ["demo"]
