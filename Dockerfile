# Password Security Auditor — isolated environment
# Minimal image, no external dependencies needed for the core tool.

FROM python:3.12-slim

WORKDIR /app

COPY . /app

# Only needed if you want to run the test suite inside the container too
RUN pip install --no-cache-dir pytest

# Default: drop into an interactive shell inside the isolated container
CMD ["/bin/bash"]
