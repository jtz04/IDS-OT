import time
import random
import os
from dotenv import load_dotenv
import paho.mqtt.client as mqtt

load_dotenv()

BROKER_IP = os.getenv("BROKER_IP", "127.0.0.1")
BROKER_PORT = int(os.getenv("BROKER_PORT", 1883))

client = mqtt.Client()
client.connect(BROKER_IP, BROKER_PORT, 60)

print(f"Emulador MQTT iniciado em {BROKER_IP}:{BROKER_PORT}...")

#variaveis de controle para o ciclo da temperatura
temperatura = 20.0  # Valor inicial
estado = "SUBINDO"
tempo_inicio_estado = time.time()

while True:
    tempo_atual = time.time()

    #logica de estados da temperatura
    if estado == "SUBINDO":
        temperatura += 2.5  # Incremento constante
        if temperatura >= 75.0:
            temperatura = 75.0
            estado = "ESTABILIZADO"
            tempo_inicio_estado = tempo_atual
            print("--> [STATUS] Temperatura estabilizada em 75°C (3s)...")

    elif estado == "ESTABILIZADO":
        # Mantém em 75°C por 3 segundos
        if tempo_atual - tempo_inicio_estado >= 3:
            estado = "PICO"
            temperatura = 100.0  # Valor máximo do pico
            tempo_inicio_estado = tempo_atual
            print("--> [ALERTA] Pico máximo de 100°C atingido (3s)!")

    elif estado == "PICO":
        # Mantém no pico de 100°C por 3 segundos
        if tempo_atual - tempo_inicio_estado >= 3:
            estado = "CAINDO"
            print("--> [STATUS] Temperatura em queda...")

    elif estado == "CAINDO":
        temperatura -= 4.0  # Queda constante
        if temperatura <= 20.0:
            temperatura = 20.0
            estado = "SUBINDO"
            print("--> [STATUS] Reiniciando ciclo de aquecimento...")

    #arredonda a temperatura para 2 casas decimais
    temp_envio = round(temperatura, 2)

    #vazao 
    vazao = round(random.uniform(12.0, 15.0), 1)

    #publica os valores puros (RAW) para o FUXA
    client.publish("fabrica/tanque1/temperatura", str(temp_envio))
    client.publish("fabrica/tanque1/vazao", str(vazao))

    print(f"[MQTT] Temp: {temp_envio}°C ({estado}) | Vazão: {vazao} L/min")
    time.sleep(1) # Atualização a cada 1 segundo para visualização fluida