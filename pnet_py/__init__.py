"""
pnet_py — porte parcial e orientado a pesquisa do p-net (PROFINET stack em C)
para Python, com escopo: AF_PACKET raw socket, RT cíclico (PPM/CPM), DCP
(Identify/Set) e temporizador cíclico de 2 ms.

Feito para rodar como host dentro de topologias mininet-sec, reproduzindo
o comportamento de tráfego da bancada LASIGE descrita no manual v1.0
(PLC_CONTROLLER <-> PLC_PLANT, FrameID 0x8000, ciclo de 2 ms).

Escopo explicitamente FORA deste porte (ver manual, seções 1-10):
  - RPC de estabelecimento de AR (pf_cmrpc.c) — aqui assume-se AR já
    estabelecido com FrameID fixo.
  - Parametrização via engineering tool (TIA Portal) / GSDML.
  - IRT (apenas RT_CLASS_1 é tratado).

*** Isto é software de instrumentação/emulação de protocolo para pesquisa
em um testbed autorizado (ver manual anexado). Não inclui nenhum código de
exploração ativa de rede (spoofing de MAC/ARP, injeção na malha real) —
isso deve ser implementado separadamente pelo pesquisador, sob a
autorização e o protocolo descritos no manual da bancada. ***
"""

from .ethernet import EthAddr, RawEthSocket
from .roles import ControllerNode, PlantNode

__all__ = ["EthAddr", "RawEthSocket", "ControllerNode", "PlantNode"]
