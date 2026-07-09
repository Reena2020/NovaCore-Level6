FROM python:3.10-slim

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FASTAPI_HOST=0.0.0.0 \
    FASTAPI_PORT=5000 \
    FASTAPI_DEBUG=false

WORKDIR /app

# Install system build dependencies (needed for compiling certain native components)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*


# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Pre-create data directories for volume mounting
RUN mkdir -p sessions

EXPOSE 5000

CMD ["python", "bootstrap.py"]
