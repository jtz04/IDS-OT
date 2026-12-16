FROM python:3.10-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    paho-mqtt \
    python-dotenv

COPY emulador_sensores.py /app/emulador_sensores.py

CMD ["python", "emulador_sensores.py"]