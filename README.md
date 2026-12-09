# pnet_py — porte parcial do p-net para Python (mininet-sec)

Porte orientado a pesquisa, com escopo combinado:

- Camada de rede **AF_PACKET** (raw socket, roda direto num nó mininet-sec)
- **PROFINET RT cíclico** (Provider/Consumer Protocol Machine — PPM/CPM)
- **PROFINET DCP** (Identify / Set) — esqueleto, a validar
- **Temporizador cíclico de 2 ms** com medição de jitter

Mapeamento para o p-net original (C), para facilitar a documentação do
seu trabalho de IC:

| Módulo Python        | Equivalente em p-net          |
|-----------------------|--------------------------------|
| `ethernet.py`          | `pf_eth.c` / `pf_os_eth.c`     |
| `rt_cyclic.py`         | parte de `pf_ppm.c`/`pf_cpm.c` (formato do APDU) |
| `ppm_cpm.py`           | `pf_ppm.c`, `pf_cpm.c`         |
| `cyclic_timer.py`      | `pf_scheduler.c` (userspace, sem RTOS) |
| `dcp.py`               | `pf_dcp.c`                     |
| `roles.py`             | aplicação acima da FSM (não tem equivalente direto 1:1; amarra PPM+CPM+lógica da malha do manual) |

## O que NÃO foi portado (fora do escopo combinado)

- Handshake de AR via RPC (`pf_cmrpc.c`, `pf_cmdev.c`) — aqui assume-se que
  o AR cíclico já está "up" com FrameID fixo (0x8000/0x8001 nos exemplos).
  Isso é adequado para emular o **tráfego que o MitM ataca**, mas não
  reproduz o estabelecimento de conexão em si.
- GSDML / parametrização via engenharia.
- IRT (apenas RT_CLASS_1).

## Antes de usar em qualquer papel ativo/MitM: validar o wire format

Os offsets de `rt_cyclic.py` e principalmente `dcp.py` seguem a especificação
pública, mas **não foram conferidos byte-a-byte contra uma captura real da
sua bancada**. Antes de confiar neles para análise ou para qualquer
intervenção ativa autorizada, rode:

```bash
tshark -r captures/baseline_intel_hw.pcap -Y 'pn_rt.frame_id == 0x8000' -V | head -80
```

e compare campo a campo com `CyclicFrame.pack()`/`unpack()`. Para DCP, gere
uma captura com um Identify Request real (ex. abrindo a lista de dispositivos
acessíveis no TIA Portal) e compare com `dcp.py`.

## Rodando os testes sem root/raw socket

```bash
cd examples
python3 test_sanity.py
```

Isso valida: round-trip do cabeçalho Ethernet+VLAN, round-trip do frame
cíclico (FrameID/CycleCounter/REAL/IOPS), construção de um DCP Identify
Request, e a convergência numérica da malha PI+motor CC usando exatamente
os coeficientes do manual da bancada (seção 2).

## Rodando nos nós mininet-sec

Dentro da topologia, em dois hosts conectados ao mesmo switch emulado:

```bash
# No host que representa o PLC_CONTROLLER:
python3 examples/run_controller.py plc1-eth0 10:d6:57:94:6f:d1 10:d6:57:94:6e:8a 1.0

# No host que representa o PLC_PLANT:
python3 examples/run_plant.py plc2-eth0 10:d6:57:94:6e:8a 10:d6:57:94:6f:d1
```

(Os MACs usados nos exemplos são os mesmos do inventário do manual da
bancada real, seção 5 — troque pelos MACs reais dos seus hosts mininet.)

## Limitações conhecidas (documentar no relatório de IC)

- **Jitter**: Python/CPython não garante determinismo de tempo real. O
  `cyclic_timer.py` mede e reporta jitter (`ppm.jitter_summary`), mas
  espere desvio padrão bem maior que os ~41–160 µs medidos na bancada
  física (seção 10 do manual) — isso é esperado e deve ser reportado,
  não escondido.
- **Sem watchdog real do switch/PLC**: o watchdog aqui é só da perspectiva
  do processo Python consumidor, não reproduz o comportamento interno do
  S7-1200.
- **DCP não validado byte-a-byte** (ver seção acima).
