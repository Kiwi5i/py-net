"""
Serialização/parse do frame PROFINET RT_CLASS_1 cíclico.

Equivalente conceitual: pf_cmina.c / pf_ppm.c / pf_cpm.c do p-net, na parte
que monta e interpreta o APDU cíclico (RTC-PDU).

Layout do payload (após o EtherType 0x8892), para RT_CLASS_1 sem IRT:

    FrameID (2 bytes)                -> identifica o IOCR (ex: 0x8000)
    DataUnit (N bytes)               -> dados de processo (IOCS/IOPS por slot)
    [Padding até o tamanho mínimo de frame, se necessário]
    CycleCounter (2 bytes)
    DataStatus (1 byte)
    TransferStatus (1 byte)

ATENÇÃO: o layout exato de IOCS/IOPS por submódulo (quantos bytes de status
por slot, offsets dentro do DataUnit) depende da configuração de AR/IOCR
específica do seu projeto TIA. Para a bancada LASIGE, o manual indica UM
sinal REAL de 32 bits por sentido -> aqui tratamos o caso simples:
    DataUnit = 4 bytes de dado (REAL) + 1 byte IOPS
Valide os offsets reais comparando com baseline_intel_hw.pcap via tshark
antes de usar isto para decidir uma intervenção ativa.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

IOXS_GOOD = 0x80  # IOPS/IOCS "GOOD", valor comum em configurações simples

# Layout do SDU (40 bytes), confirmado via hex dump real de DOIS frames de
# baseline_intel_hw.pcap. IMPORTANTE: o layout NÃO é o mesmo nos dois
# sentidos (provavelmente por causa da ordem dos submódulos na config
# GSDML/TIA de cada lado) -- por isso existem dois presets abaixo, e não
# uma única constante.
#
# Plant -> Controller (frame 1, FrameID 0x8000):
#   offset 0      : 0x80  (status)
#   offset 1..4   : REAL big-endian (3c b5 93 f9 = 0.0221653 = y[k])
#   offset 5      : 0x80  (status)
#   offset 6..39  : zero (padding)
#
# Controller -> Plant (frame 2, FrameID 0x8000):
#   offset 0..3   : REAL big-endian (39 de b3 08 = 0.00042476... = u[k])
#   offset 4      : 0x80  (status)
#   offset 5      : 0x80  (status)
#   offset 6..39  : zero (padding)
#
# Os dois bytes de status valem 0x80 nos dois sentidos no baseline "tudo OK"
# -- tratamos ambos como uma constante IOXS_GOOD; se precisar diferenciá-los
# (ex. simular falha), confirme o significado exato (IOPS vs IOCS, de qual
# submódulo) contra o GSDML/projeto TIA.
SDU_SIZE = 40


@dataclass
class SDULayout:
    """Descreve onde o REAL de processo e os bytes de status ficam dentro do SDU."""

    data_offset: int
    status_offsets: tuple[int, ...]


LAYOUT_PLANT_TO_CONTROLLER = SDULayout(data_offset=1, status_offsets=(0, 5))
LAYOUT_CONTROLLER_TO_PLANT = SDULayout(data_offset=0, status_offsets=(4, 5))


@dataclass
class CyclicFrame:
    frame_id: int
    data: bytes  # payload de processo cru (ex.: 4 bytes REAL + 1 byte IOPS)
    cycle_counter: int
    data_status: int
    transfer_status: int = 0

    def pack(self) -> bytes:
        body = struct.pack("!H", self.frame_id) + self.data
        body += struct.pack(
            "!HBB", self.cycle_counter & 0xFFFF, self.data_status, self.transfer_status
        )
        return body

    @classmethod
    def unpack(cls, payload: bytes) -> "CyclicFrame":
        frame_id = struct.unpack("!H", payload[0:2])[0]
        # Os últimos 4 bytes são sempre CycleCounter(2) + DataStatus(1) + TransferStatus(1)
        data = payload[2:-4]
        cycle_counter, data_status, transfer_status = struct.unpack(
            "!HBB", payload[-4:]
        )
        return cls(frame_id, data, cycle_counter, data_status, transfer_status)


def pack_real(value: float) -> bytes:
    """PROFINET usa big-endian (network byte order) para REAL (float32)."""
    return struct.pack("!f", value)


def unpack_real(raw: bytes) -> float:
    return struct.unpack("!f", raw[:4])[0]


def build_process_data(
    value: float,
    layout: SDULayout,
    iops: int = IOXS_GOOD,
    sdu_size: int = SDU_SIZE,
) -> bytes:
    """Monta o DataUnit (Cyclic Service Data Unit) para o layout do sentido dado."""
    body = bytearray(sdu_size)
    body[layout.data_offset : layout.data_offset + 4] = pack_real(value)
    for off in layout.status_offsets:
        if off < sdu_size:
            body[off] = iops & 0xFF
    return bytes(body)


def parse_process_data(data: bytes, layout: SDULayout) -> tuple[float, int]:
    value = unpack_real(data[layout.data_offset : layout.data_offset + 4])
    first_status_off = layout.status_offsets[0] if layout.status_offsets else None
    iops = data[first_status_off] if first_status_off is not None and len(data) > first_status_off else 0
    return value, iops


# DataStatus: bit 0 = Primary/Backup (1=Primary), bit 2 = Run/Stop,
# bit 3 = ProviderState (1=Run), bit 5 = DataValid.
# (conferir mapeamento exato de bits no projeto p-net: pf_block_reader.c
# tem as máscaras PNET_DATA_STATUS_BIT_*)
DATA_STATUS_RUN_VALID_PRIMARY = 0x35  # valor citado no manual como baseline
