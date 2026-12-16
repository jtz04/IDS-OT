1. Conceitos Fundamentais do Docker

Antes de iniciar a montagem da infraestrutura, é essencial entender as peças fundamentais que compõem o ecossistema Docker:

    Imagem Docker: É um modelo (template) imutável de leitura que contém o sistema operacional base, bibliotecas, códigos e dependências necessárias para executar um programa. Pense nela como a "instalação" congelada de um sistema.

    Contêiner Docker: É a instância em execução criada a partir de uma imagem. O contêiner roda de forma isolada do restante da sua máquina hospedeira. Se a imagem é a planta de uma casa, o contêiner é a casa construída.

    Dockerfile: Um arquivo de texto com scripts e instruções sequenciais de como construir uma imagem customizada a partir do código fonte.

    Docker Compose: Uma ferramenta de orquestração que permite definir, gerenciar e rodar múltiplos contêineres simultaneamente a partir de um único arquivo de configuração (docker-compose.yml).   
    docker-compose.yml

    Rede Docker (Bridge): Uma rede virtual criada internamente pelo Docker para permitir que contêineres se comuniquem diretamente entre si via IP estático ou nome do serviço.

    Volume Docker: Um mecanismo para vincular uma pasta da sua máquina física a uma pasta dentro do contêiner, garantindo a persistência dos dados e a edição de arquivos em tempo real.

2. Requisitos e Instalação (Windows e Linux)
## Instalação no Windows

    Habilitar o WSL 2 (Windows Subsystem for Linux):

        Abra o PowerShell como Administrador.

        Execute o comando:
        PowerShell

        wsl --install

        Reinicie o computador após a conclusão da instalação.

    Instalar o Docker Desktop:

        Baixe o instalador oficial do Docker Desktop for Windows.

        Execute o instalador e certifique-se de manter marcada a opção "Use WSL 2 instead of Hyper-V".

        Abra o Docker Desktop e aguarde a inicialização até que o ícone do Docker exiba o status Running.

    Verificar no Terminal:

        Abra o Prompt de Comando (CMD) ou PowerShell e digite:
        DOS

        docker --version
        docker compose version

## Instalação no Linux (Ubuntu / Debian)

    Atualizar o repositório e instalar dependências:
    Bash

    sudo apt-get update
    sudo apt-get install -y ca-certificates curl gnupg

    Adicionar a chave oficial e o repositório do Docker:
    Bash

    sudo install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    sudo chmod a+r /etc/apt/keyrings/docker.gpg

    echo \
      "deb [arch="$(dpkg --print-architecture)" signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
      "$(. /etc/os-release && echo "$VERSION_CODENAME")" stable" | \
      sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

    Instalar a engine do Docker e o plugin Compose:
    Bash

    sudo apt-get update
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    Permitir a execução do Docker sem sudo:
    Bash

    sudo usermod -aG docker $USER

    Encerre a sessão (fazer logoff) e entre novamente para aplicar as permissões do grupo.

    Verificar a instalação:
    Bash

    docker --version
    docker compose version

3. Arquitetura do Ambiente e Estrutura dos Arquivos

A infraestrutura industrial virtualizada utiliza o arquivo docker-compose.yml e o arquivo .env para coordenar os seguintes componentes:   
.env+ 1

    Rede Virtual (tcc-net): Sub-rede privada criada no intervalo de IP 172.25.0.0/16, garantindo que os equipamentos industriais virtuais tenham endereços fixos predefinidos.   
    docker-compose.yml

    Broker MQTT (tcc-mqtt): Baseado na imagem eclipse-mosquitto:latest. Atua como a central de mensagens de sensores. Alocado no IP 172.25.0.2 com a porta 1883 exposta para a máquina física.   
    docker-compose.yml

    Emulador de Sensores (tcc-sensor): Compilado localmente a partir da pasta ./sensor. Simula variáveis de processo e publica mensagens MQTT para o broker no IP 172.25.0.5.   
    docker-compose.yml

    CLP Virtual (tcc-openplc): Ambiente OpenPLC v3 baixado e construído a partir do repositório remoto. Ocupa o IP 172.25.0.3 e disponibiliza a interface web na porta 8080 e comunicação industrial Modbus TCP na porta 502.   
    docker-compose.yml

    Supervisório SCADA (tcc-fuxa): Baseado na imagem frangoteam/fuxa:latest. Alocado no IP 172.25.0.4 e disponibiliza a interface HMI/SCADA na porta 1881.   
    docker-compose.yml

    IDS / Sniffer de Rede (tcc-ids): Compilado a partir da pasta ./core_ids. Utiliza a diretiva network_mode: "service:fuxa" para se acoplar à interface de rede do supervisório FUXA, permitindo a captura detalhada de tráfego usando permissões de rede avançadas (NET_ADMIN e NET_RAW).   
    docker-compose.yml

O arquivo .env define os parâmetros iniciais de comunicação local do servidor MQTT (BROKER_IP=127.0.0.1 e BROKER_PORT=1883).   
.env
4. Organização das Pastas antes da Execução

Certifique-se de que a estrutura de diretórios em seu computador siga a organização abaixo antes de rodar os comandos:
Plaintext

seu-projeto/
├── .env
├── docker-compose.yml
├── mosquitto/
│   └── config/
│       └── mosquitto.conf
├── sensor/
│   ├── Dockerfile
│   └── (arquivos do código fonte do sensor)
└── core_ids/
    ├── Dockerfile
    └── (arquivos do código fonte do IDS)

    Configuração prévia obrigatória do Mosquitto:

    Caso o arquivo ./mosquitto/config/mosquitto.conf não exista, crie o arquivo com o conteúdo mínimo abaixo para permitir a conexão dos sensores sem autenticação prévia:
    Plaintext

    listener 1883
    allow_anonymous true

5. Passo a Passo para Montar e Subir o Ambiente

    Abra o terminal (PowerShell / CMD no Windows ou Terminal no Linux).

    Navegue até a pasta onde estão salvos os arquivos docker-compose.yml e .env:
    Bash

    cd /caminho/para/seu-projeto

    Execute o comando para construir as imagens locais e iniciar todos os serviços em segundo plano:
    Bash

    docker compose up -d --build

    (Em instalações legadas do Docker, use docker-compose up -d --build).

    Aguarde o término do download das imagens base e o processo de compilação do OpenPLC, Sensor e IDS.

    Confirme se todos os contêineres foram iniciados com sucesso:
    Bash

    docker compose ps

6. Comandos Essenciais do Docker para Operação
Verificação do Estado do Sistema

    Listar contêineres ativos:
    Bash

    docker ps

    Listar todos os contêineres (incluindo os parados ou com falha):
    Bash

    docker ps -a

    Listar imagens armazenadas localmente:
    Bash

    docker images

Leitura de Logs (Diagnóstico de Erros)

    Visualizar logs de todos os serviços simultaneamente:
    Bash

    docker compose logs -f

    Visualizar logs de um contêiner específico (ex: CLP ou IDS):
    Bash

    docker compose logs -f openplc
    docker compose logs -f sensor-ids

Interrupção e Reinicialização

    Parar a execução do ambiente sem excluir os dados:
    Bash

    docker compose stop

    Iniciar o ambiente previamente parado:
    Bash

    docker compose start

    Destruir o ambiente (parar contêineres e remover redes virtuais criadas):
    Bash

    docker compose down

Como Acessar o Terminal Interno de um Contêiner

Para inspecionar arquivos ou rodar comandos diretamente no sistema operacional de um contêiner em execução, utilize o comando docker exec:

    Acessar o terminal do OpenPLC:
    Bash

    docker exec -it tcc-openplc /bin/bash

    Acessar o terminal do IDS:
    Bash

    docker exec -it tcc-ids /bin/bash

    Acessar o terminal do Mosquitto:
    Bash

    docker exec -it tcc-mqtt sh

Para fechar a conexão com o contêiner e voltar ao terminal da sua máquina, digite exit e pressione Enter.

7. Acesso às Interfaces do Ambiente Industrial

Com os contêineres rodando, os serviços estarão acessíveis através das seguintes portas do seu computador:

    OpenPLC v3 (Interface de Programação do CLP):

    Acesse no navegador: http://localhost:8080

    (Login padrão: Usuário openplc | Senha openplc)

    FUXA (Supervisório SCADA / HMI):

    Acesse no navegador: http://localhost:1881

    Broker Mosquitto (MQTT):

    Endereço de acesso externo: localhost:1883 | Endereço interno da rede Docker: 172.25.0.2:1883   
    docker-compose.yml

    Comunicação Modbus TCP (OpenPLC):

    Porta 502 no localhost ou no IP 172.25.0.3   
    docker-compose.yml

8. Ajustes e Cuidados Específicos por Sistema Operacional
## Diferenças no Windows

    Quebra de Linha dos Arquivos (CRLF vs LF):

    O Windows salva arquivos com final de linha no padrão CRLF. Se scripts Python ou arquivos bash dentro dos diretórios ./sensor ou ./core_ids forem salvos com CRLF, o Linux do contêiner retornará o erro /bin/sh: ^M: not found. Configure o seu editor de texto (como VS Code) para que o final de linha de todos os arquivos seja LF.   
    docker-compose.yml

    Compartilhamento de Drives no Docker Desktop:

    Caso o Docker não consiga criar os volumes mapeados (./mosquitto/config/mosquitto.conf), certifique-se de que a pasta do projeto possui permissões de compartilhamento ativas em Docker Desktop > Settings > Resources > File Sharing.   
    docker-compose.yml

## Diferenças no Linux

    Permissões de Arquivos em Volumes Mapeados:

    O Docker no Linux executa processos internos como superusuário (root). Caso o contêiner crie arquivos nas pastas mapeadas (./mosquitto ou ./core_ids), o seu usuário local pode perder o acesso de edição a esses arquivos. Para resolver problemas de permissão local no Linux, execute:   
    docker-compose.yml
    Bash

    sudo chown -R $USER:$USER ./mosquitto ./core_ids

## Conflito de Portas (Windows e Linux)

Se o comando docker compose up indicar falha com a mensagem port is already allocated:

    Verifique se você já possui serviços locais como Mosquitto, bancos de dados ou servidores web rodando nas portas 1883, 8080, 1881 ou 502.

    Interrompa os serviços locais que estiverem ocupando essas portas antes de subir o ambiente Docker.