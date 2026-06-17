FROM python:3.13-slim-bookworm

WORKDIR /app

# System + Python deps
RUN apt-get update \
    && apt-get install --yes --no-install-recommends gcc g++ \
    && pip3 install --no-cache-dir \
        flask requests uwsgi \
        langchain>=0.3.16 langgraph langchain-community \
        langchain-openai>=0.3.0 langchain-ollama>=0.1.0 \
    && apt-get autoremove --yes gcc g++ \
    && rm -rf /var/lib/apt/lists/*

# Non-root user
RUN addgroup --system appgroup && adduser --system appuser --ingroup appgroup --disabled-password

# Copy app
COPY LLMHandler2/llm_handler.py ./llm_handler.py
COPY LLMHandler2/llm_response.py ./llm_response.py
COPY LLMHandler2/llm_wrapper.py ./llm_wrapper.py
COPY LLMHandler2/llm_wrapper.ini ./llm_wrapper.ini
COPY LLMHandler2/deception_engine ./deception_engine
COPY LLMHandler2/prompts ./prompts

# Expose runtime port (uwsgi http socket in .ini is 8001)
EXPOSE 8001

USER appuser

# Support optional build-time ARGs,
# but prefer runtime env vars in docker-compose 'environment:'.
ARG OLLAMA_BASE_URL
ARG PROVIDER
ARG OPENAI_API_KEY

# Default entrypoint
ENTRYPOINT ["uwsgi", "--ini", "llm_wrapper.ini"]
