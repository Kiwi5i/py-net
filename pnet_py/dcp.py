"""
PROFINET DCP (Discovery and Configuration Protocol) - Identify / Set.

Equivalente conceitual: pf_dcp.c do p-net.

*** AVISO DE VALIDAÇÃO ***
Os valores de FrameID e ServiceID abaixo seguem a especificação pública
IEC 61158-6-10, mas você DEVE confirmar cada um contra:
  1. O código-fonte do p-net (pf_dcp.c, defines PF_DCP_*），e
  2. Uma captura real da sua bancada (DCP Identify costuma ser multicast,
     fácil de gerar com `pniocg`/engineering tool ou até o próprio TIA
     Portal durante a busca de dispositivos acessíveis).

Use:
    tshark -r captures/<algum_pcap_com_dcp>.pcap -Y "dcp" -V
para conferir campo a campo antes de usar isto em qualquer papel ativo
(responder DCP de um PLC emulado, por exemplo).

Este módulo implementa só o suficiente para:
  - Montar um DCP Identify Request (multicast, para descobrir dispositivos).
  - Parsear um DCP Identify Response simples (NameOfStation, aliás básico).
  - Montar/parsear um DCP Get/Set mínimo (ex.: ler NameOfStation).
Não implementa o conjunto completo de opções/suboptions do padrão.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

from .ethernet import EthAddr

# FrameIDs DCP (IEC 61158-6-10) — CONFERIR contra p-net/captura real
DCP_FRAME_ID_HELLO = 0xFEFC
DCP_FRAME_ID_GET_SET = 0xFEFD
DCP_FRAME_ID_IDENTIFY_REQUEST = 0xFEFE
DCP_FRAME_ID_IDENTIFY_RESPONSE = 0xFEFF

# Multicast MAC usado pelo Identify Request
DCP_IDENTIFY_MULTICAST_MAC = EthAddr.from_str("01:0e:cf:00:00:00")


class DCPServiceID(IntEnum):
    GET = 3
    SET = 4
    IDENTIFY = 5
    HELLO = 6


class DCPServiceType(IntEnum):
    REQUEST = 0
    RESPONSE_SUCCESS = 1
    RESPONSE_UNSUPPORTED = 5


# Option/Suboption mais comuns para identificação básica
DCP_OPTION_ALL = 0xFF
DCP_SUBOPTION_ALL = 0xFF
DCP_OPTION_DEVICE_PROPERTIES = 0x02
DCP_SUBOPTION_NAME_OF_STATION = 0x02
DCP_SUBOPTION_DEVICE_ID = 0x03


@dataclass
class DCPBlock:
    option: int
    suboption: int
    data: bytes

    def pack(self) -> bytes:
        length = len(self.data)
        padded = self.data + (b"\x00" if length % 2 else b"")  # blocos DCP são alinhados em 2 bytes
        return struct.pack("!BBH", self.option, self.suboption, length) + padded

    @staticmethod
    def unpack_all(buf: bytes) -> list["DCPBlock"]:
        blocks = []
        i = 0
        while i + 4 <= len(buf):
            option, suboption, length = struct.unpack("!BBH", buf[i : i + 4])
            data = buf[i + 4 : i + 4 + length]
            blocks.append(DCPBlock(option, suboption, data))
            i += 4 + length + (length % 2)
        return blocks


@dataclass
class DCPHeader:
    service_id: int
    service_type: int
    xid: int
    response_delay: int
    data_length: int

    def pack(self) -> bytes:
        return struct.pack(
            "!BBIHH", self.service_id, self.service_type, self.xid, self.response_delay, self.data_length
        )

    @classmethod
    def unpack(cls, buf: bytes) -> "DCPHeader":
        service_id, service_type, xid, response_delay, data_length = struct.unpack(
            "!BBIHH", buf[0:10]
        )
        return cls(service_id, service_type, xid, response_delay, data_length)

    SIZE = 10


def build_identify_request(xid: int) -> bytes:
    """Payload DCP (após FrameID) para um Identify Request 'ALL'."""
    block = DCPBlock(DCP_OPTION_ALL, DCP_SUBOPTION_ALL, b"")
    body = block.pack()
    header = DCPHeader(
        service_id=DCPServiceID.IDENTIFY,
        service_type=DCPServiceType.REQUEST,
        xid=xid,
        response_delay=0,
        data_length=len(body),
    )
    return header.pack() + body


def parse_identify_response(payload: bytes) -> tuple[DCPHeader, list[DCPBlock]]:
    header = DCPHeader.unpack(payload)
    blocks = DCPBlock.unpack_all(payload[DCPHeader.SIZE : DCPHeader.SIZE + header.data_length])
    return header, blocks


def extract_name_of_station(blocks: list[DCPBlock]) -> str | None:
    for b in blocks:
        if b.option == DCP_OPTION_DEVICE_PROPERTIES and b.suboption == DCP_SUBOPTION_NAME_OF_STATION:
            return b.data.rstrip(b"\x00").decode("ascii", errors="replace")
    return None
