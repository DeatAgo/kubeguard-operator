FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY operator.py .

RUN mkdir -p /app/forensics

CMD ["kopf", "run", "/app/operator.py", "--standalone", "--namespace=default"]
