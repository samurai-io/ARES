FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --disable-pip-version-check --no-cache-dir -r requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY *.py ./
COPY static ./static
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8797", "--no-access-log", "--no-proxy-headers"]
