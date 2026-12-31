FROM python:3.12-slim

WORKDIR /app
COPY relay_server.py /app/relay_server.py

ENV LANDROP_RELAY_TOKEN=""
EXPOSE 9765

CMD ["python", "-u", "/app/relay_server.py", "--host", "0.0.0.0", "--port", "9765"]
