import os
import struct
from datetime import datetime

import pandas as pd

from scapy.all import sniff, IP, TCP


# ============================================================
# CONFIGURAÇÕES
# ============================================================

PORTA_MODBUS = 502
PORTA_MQTT = 1883

CAMINHO_CSV = "/app/logs.csv"

INTERFACE = None

BPF_FILTER = f"tcp port {PORTA_MODBUS} or tcp port {PORTA_MQTT}"


# ============================================================
# NOMES DOS PACOTES MQTT
# ============================================================

MQTT_TYPES = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
    15: "AUTH",
}

from scapy.all import get_if_list


def encontrar_interface_captura():
    """
    Seleciona a interface de rede utilizada pelo
    container para captura de tráfego.

    Como o IDS utiliza o namespace de rede do FUXA,
    a interface eth0 é a interface de captura.
    """

    interfaces = get_if_list()

    if "eth0" not in interfaces:
        raise RuntimeError(
            f"Interface eth0 não encontrada. "
            f"Interfaces disponíveis: {interfaces}"
        )

    print("Interface de captura selecionada: eth0")

    return "eth0"

# ============================================================
# SNIFFER
# ============================================================

class SnifferOT:

    def __init__(self, interface=None):

        if interface is None:
           interface = encontrar_interface_captura()

        self.interface = interface

        self.lista_de_logs = []

        # Buffer TCP por fluxo.
        #
        # Cada conexão terá seu próprio buffer:
        #
        # (IP1, porta1, IP2, porta2)
        #
        # -> bytes recebidos
        self.buffers_tcp = {}

        print("=" * 80)
        print(" OT SNIFFER - MODBUS TCP / MQTT ")
        print("=" * 80)

        print(f"Interface : {self.interface}")
        print(f"Filtro    : {BPF_FILTER}")
        print(f"CSV       : {CAMINHO_CSV}")

        print("=" * 80)


    # ========================================================
    # IDENTIFICA FLUXO TCP
    # ========================================================

    def _identificar_fluxo(self, pkt):

        src = pkt[IP].src
        dst = pkt[IP].dst

        sport = pkt[TCP].sport
        dport = pkt[TCP].dport

        return (src, sport, dst, dport)


    # ========================================================
    # ADICIONA PACOTE AO BUFFER
    # ========================================================

    def _adicionar_buffer(self, pkt):

        fluxo = self._identificar_fluxo(pkt)

        payload = bytes(pkt[TCP].payload)

        if not payload:
            return None

        if fluxo not in self.buffers_tcp:
            self.buffers_tcp[fluxo] = b""

        self.buffers_tcp[fluxo] += payload

        return fluxo


    # ========================================================
    # PARSER MODBUS TCP
    # ========================================================

    def _parse_modbus(self, buffer):

        mensagens = []

        while True:

            # MBAP Header possui pelo menos 7 bytes:
            #
            # Transaction ID = 2
            # Protocol ID    = 2
            # Length         = 2
            # Unit ID        = 1

            if len(buffer) < 7:
                break

            transaction_id = int.from_bytes(
                buffer[0:2],
                byteorder="big"
            )

            protocol_id = int.from_bytes(
                buffer[2:4],
                byteorder="big"
            )

            length = int.from_bytes(
                buffer[4:6],
                byteorder="big"
            )

            unit_id = buffer[6]

            # O tamanho total do ADU é:
            #
            # 6 bytes MBAP
            # +
            # length bytes

            tamanho_total = 6 + length

            if len(buffer) < tamanho_total:
                break

            mensagem = buffer[:tamanho_total]

            # Function Code fica depois de:
            #
            # MBAP = 6 bytes
            # Unit ID = 1 byte
            #
            # Portanto índice 7.

            if len(mensagem) >= 8:

                func_code = mensagem[7]

                # Códigos >= 0x80 são respostas de exceção
                if func_code & 0x80:

                    funcao = f"EXCEPTION ({func_code & 0x7F})"

                else:

                    funcao = f"Code {func_code}"

            else:

                funcao = "Unknown"

            mensagens.append(
                {
                    "mensagem": mensagem,
                    "transaction_id": transaction_id,
                    "protocol_id": protocol_id,
                    "length": length,
                    "unit_id": unit_id,
                    "funcao": funcao,
                }
            )

            buffer = buffer[tamanho_total:]

        return mensagens, buffer


    # ========================================================
    # DECODIFICA MQTT REMAINING LENGTH
    # ========================================================

    def _mqtt_remaining_length(self, data):

        multiplier = 1
        value = 0

        for i in range(4):

            if i >= len(data):
                return None, 0

            byte = data[i]

            value += (byte & 127) * multiplier

            if (byte & 128) == 0:

                return value, i + 1

            multiplier *= 128

        return None, 0


    # ========================================================
    # PARSER MQTT
    # ========================================================

    def _parse_mqtt(self, buffer):

        mensagens = []

        while True:

            # Precisamos pelo menos do primeiro byte
            if len(buffer) < 2:
                break

            primeiro_byte = buffer[0]

            mqtt_type = primeiro_byte >> 4

            remaining_length, tamanho_rl = \
                self._mqtt_remaining_length(buffer[1:])

            if remaining_length is None:
                break

            tamanho_total = 1 + tamanho_rl + remaining_length

            if len(buffer) < tamanho_total:
                break

            mensagem = buffer[:tamanho_total]

            nome_tipo = MQTT_TYPES.get(
                mqtt_type,
                f"TYPE_{mqtt_type}"
            )

            mensagens.append(
                {
                    "mensagem": mensagem,
                    "tipo": mqtt_type,
                    "tipo_nome": nome_tipo,
                    "remaining_length": remaining_length,
                }
            )

            buffer = buffer[tamanho_total:]

        return mensagens, buffer


    # ========================================================
    # CRIA LOG
    # ========================================================

    def _registrar_log(
        self,
        pkt,
        protocolo,
        acao,
        detalhes=""
    ):

        registro = {

            "Horario":
                datetime.fromtimestamp(
                    float(pkt.time)
                ).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                ),

            "Protocolo":
                protocolo,

            "Acao_Funcao":
                acao,

            "Detalhes":
                detalhes,

            "IP_Origem":
                pkt[IP].src,

            "Porta_Origem":
                pkt[TCP].sport,

            "IP_Destino":
                pkt[IP].dst,

            "Porta_Destino":
                pkt[TCP].dport,

            "Tamanho_TCP":
                len(pkt[TCP].payload),
        }

        self.lista_de_logs.append(registro)

        print(
            f"[{registro['Horario']}] "
            f"{protocolo:<10} | "
            f"{acao:<20} | "
            f"{registro['IP_Origem']}:{registro['Porta_Origem']} "
            f"-> "
            f"{registro['IP_Destino']}:{registro['Porta_Destino']} "
            f"| {detalhes}"
        )


    # ========================================================
    # PROCESSA MODBUS
    # ========================================================

    def _processar_modbus(self, pkt, fluxo):

        buffer = self.buffers_tcp[fluxo]

        mensagens, restante = self._parse_modbus(buffer)

        self.buffers_tcp[fluxo] = restante

        for mensagem in mensagens:

            if pkt[TCP].dport == PORTA_MODBUS:

                direcao = "Request"

            else:

                direcao = "Response"

            acao = (
                f"{direcao} "
                f"({mensagem['funcao']})"
            )

            detalhes = (
                f"Transaction={mensagem['transaction_id']} "
                f"Unit={mensagem['unit_id']}"
            )

            self._registrar_log(
                pkt,
                "Modbus TCP",
                acao,
                detalhes
            )


    # ========================================================
    # PROCESSA MQTT
    # ========================================================

    def _processar_mqtt(self, pkt, fluxo):

        buffer = self.buffers_tcp[fluxo]

        mensagens, restante = self._parse_mqtt(buffer)

        self.buffers_tcp[fluxo] = restante

        for mensagem in mensagens:

            acao = mensagem["tipo_nome"]

            detalhes = (
                f"RemainingLength="
                f"{mensagem['remaining_length']}"
            )

            self._registrar_log(
                pkt,
                "MQTT",
                acao,
                detalhes
            )


    # ========================================================
    # PROCESSAMENTO PRINCIPAL
    # ========================================================

    def processar_pacote(self, pkt):

        if not pkt.haslayer(IP):
            return

        if not pkt.haslayer(TCP):
            return

        sport = pkt[TCP].sport
        dport = pkt[TCP].dport

        # Só nos interessa tráfego Modbus/MQTT
        if sport not in (PORTA_MODBUS, PORTA_MQTT) and \
           dport not in (PORTA_MODBUS, PORTA_MQTT):

            return

        # Ignora SYN/ACK sem payload
        if not pkt[TCP].payload:

            return

        fluxo = self._adicionar_buffer(pkt)

        if fluxo is None:
            return

        # ----------------------------------------------------
        # MODBUS
        # ----------------------------------------------------

        if sport == PORTA_MODBUS or dport == PORTA_MODBUS:

            self._processar_modbus(
                pkt,
                fluxo
            )

        # ----------------------------------------------------
        # MQTT
        # ----------------------------------------------------

        elif sport == PORTA_MQTT or dport == PORTA_MQTT:

            self._processar_mqtt(
                pkt,
                fluxo
            )

        # ----------------------------------------------------
        # EXPORTAÇÃO
        # ----------------------------------------------------

        if len(self.lista_de_logs) >= 10:

            self.exportar_para_csv()


    # ========================================================
    # EXPORTA CSV
    # ========================================================

    def exportar_para_csv(self):

        if not self.lista_de_logs:
            return

        df = pd.DataFrame(
            self.lista_de_logs
        )

        ordem_colunas = [
            "Horario",
            "Protocolo",
            "Acao_Funcao",
            "Detalhes",
            "IP_Origem",
            "Porta_Origem",
            "IP_Destino",
            "Porta_Destino",
            "Tamanho_TCP"
        ]

        df = df[ordem_colunas]

        print("\n")
        print("=" * 100)
        print(" PACOTES DETECTADOS ")
        print("=" * 100)

        print(
            df.to_string(
                index=False
            )
        )

        print("=" * 100)
        print()

        # Cria diretório caso necessário
        diretorio = os.path.dirname(
            CAMINHO_CSV
        )

        if diretorio:
            os.makedirs(
                diretorio,
                exist_ok=True
            )

        # Verifica se precisa escrever header
        write_header = (
            not os.path.exists(
                CAMINHO_CSV
            )
            or
            os.path.getsize(
                CAMINHO_CSV
            ) == 0
        )

        df.to_csv(
            CAMINHO_CSV,
            sep=";",
            index=False,
            mode="a",
            header=write_header
        )

        self.lista_de_logs.clear()


    # ========================================================
    # INICIA CAPTURA
    # ========================================================

    def iniciar(self):

        print()
        print("Iniciando captura...")
        print()

        print(
            f"Interface: {self.interface}"
        )

        print(
            f"Filtro BPF: {BPF_FILTER}"
        )

        print()
        print(
            "Aguardando tráfego Modbus TCP / MQTT..."
        )

        print(
            "Pressione Ctrl+C para parar."
        )

        print()

        try:

            sniff(
                iface=self.interface,
                filter=BPF_FILTER,
                prn=self.processar_pacote,
                store=False
            )

        except PermissionError:

            print(
                "ERRO: permissão insuficiente "
                "para captura de pacotes."
            )

        except KeyboardInterrupt:

            print()
            print(
                "Captura interrompida."
            )

        finally:

            print(
                "Salvando dados restantes..."
            )

            self.exportar_para_csv()


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    app = SnifferOT(
        interface=INTERFACE
    )

    app.iniciar()