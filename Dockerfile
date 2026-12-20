FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY NovaX.py .
ENV NOVA_HOSTED=1
CMD ["python", "NovaX.py"]
