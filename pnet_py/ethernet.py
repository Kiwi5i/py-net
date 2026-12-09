"""
Camada de rede AF_PACKET (equivalente a pf_eth.c / pf_os_eth.c do p-net).

Responsável por:
  - Abrir um raw socket ligado a uma interface (ex: um host do mininet-sec).
  - Enviar/receber frames Ethernet crus, incluindo o frame completo
    (cabeçalho Ethernet + tag 802.1Q opcional + payload).
  - NÃO interpreta o conteúdo do payload (isso é papel de rt_cyclic.py / dcp.py).

Equivalente conceitual em p-net: os.c (pf_eth_* / pf_os_eth_*) que abre o
socket cru e expõe send/recv para a FSM do stack.
"""

from __future__ import annotations

import ctypes
import fcntl
import socket
import struct
from dataclasses import dataclass

# ---- EtherTypes relevantes ao PROFINET --------------------------------
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_PROFINET = 0x8892  # RT cíclico e DCP usam este EtherType "interno"

# ioctl para obter o índice da interface (necessário em alguns binds)
SIOCGIFINDEX = 0x8933


@dataclass
class EthAddr:
    """Endereço MAC como 6 bytes."""

    raw: bytes

    @classmethod
    def from_str(cls, mac: str) -> "EthAddr":
        return cls(bytes.fromhex(mac.replace(":", "")))

    def __str__(self) -> str:
        return ":".join(f"{b:02x}" for b in self.raw)


BROADCAST = EthAddr(b"\xff\xff\xff\xff\xff\xff")


class RawEthSocket:
    """
    Raw socket AF_PACKET/SOCK_RAW ligado a uma interface específica.

    Em um nó mininet-sec isso normalmente será a interface do host
    virtual (ex: 'plc-eth0'), já dentro do namespace de rede do nó —
    por isso falamos diretamente com AF_PACKET em vez de qualquer
    biblioteca que dependa de IP.
    """

    def __init__(self, ifname: str, recv_timeout: float | None = None):
        self.ifname = ifname
        # ETH_P_ALL para receber tudo (filtragem de EtherType é feita depois,
        # em software, para simplicidade e para permitir sniffing/MitM).
        self.sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)
        )
        self.sock.bind((ifname, 0))
        if recv_timeout is not None:
            self.sock.settimeout(recv_timeout)

        self.my_mac = EthAddr(self._get_hw_addr(ifname))

    def _get_hw_addr(self, ifname: str) -> bytes:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        info = fcntl.ioctl(
            s.fileno(),
            0x8927,  # SIOCGIFHWADDR
            struct.pack("256s", ifname[:15].encode("utf-8")),
        )
        s.close()
        return info[18:24]

    def send(self, frame: bytes) -> int:
        """Envia um frame Ethernet completo (já serializado)."""
        return self.sock.send(frame)

    def recv(self, bufsize: int = 2048) -> bytes:
        """Recebe um frame Ethernet cru (bloqueante, respeita recv_timeout)."""
        return self.sock.recv(bufsize)

    def fileno(self) -> int:
        """Útil para usar select()/epoll() com múltiplos sockets (ex: PPM+CPM)."""
        return self.sock.fileno()

    def close(self):
        self.sock.close()


def build_eth_header(
    dst: EthAddr,
    src: EthAddr,
    ethertype: int,
    vlan_id: int | None = None,
    pcp: int = 0,
) -> bytes:
    """
    Monta cabeçalho Ethernet, com tag 802.1Q opcional.

    No manual da bancada: VLAN 0, PCP 6 para o tráfego cíclico RT, com
    EtherType externo 0x8100 (a tag) envolvendo o EtherType interno 0x8892.
    """
    header = dst.raw + src.raw
    if vlan_id is not None:
        # TCI = PCP(3 bits) | DEI(1 bit, =0) | VLAN ID(12 bits)
        tci = ((pcp & 0x7) << 13) | (vlan_id & 0x0FFF)
        header += struct.pack("!HH", ETHERTYPE_VLAN, tci)
    header += struct.pack("!H", ethertype)
    return header


def parse_eth_header(frame: bytes) -> tuple[EthAddr, EthAddr, int, int | None, int, int]:
    """
    Faz o parse do cabeçalho Ethernet, retornando:
        (dst, src, ethertype_final, vlan_id_ou_None, pcp, offset_do_payload)

    offset_do_payload é o índice de 'frame' onde o payload PROFINET começa
    (logo após o EtherType 0x8892).
    """
    dst = EthAddr(frame[0:6])
    src = EthAddr(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]

    if ethertype == ETHERTYPE_VLAN:
        tci = struct.unpack("!H", frame[14:16])[0]
        vlan_id = tci & 0x0FFF
        pcp = (tci >> 13) & 0x7
        inner_ethertype = struct.unpack("!H", frame[16:18])[0]
        return dst, src, inner_ethertype, vlan_id, pcp, 18

    return dst, src, ethertype, None, 0, 14
