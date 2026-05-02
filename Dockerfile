FROM python:3.10-slim

RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user PATH=/home/user/.local/bin:$PATH
WORKDIR $HOME/app

# Install dependencies
ARG CACHEBUST=v11
RUN echo $CACHEBUST && pip install --no-cache-dir --user \
    "gradio==3.50.2" \
    "starlette==0.28.0" \
    "jinja2==3.1.2" \
    "cvss>=3.6.0"

COPY --chown=user . .

EXPOSE 7860
ENV GRADIO_SERVER_NAME=0.0.0.0

# Default to Gradio UI, but can be overridden for CLI
CMD ["python", "zerocyber_final.py"]
