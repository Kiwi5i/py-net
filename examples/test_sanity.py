#!/usr/bin/env python3
"""
Testes de sanidade que NÃO precisam de root nem de interface de rede real.
Rode com: python3 test_sanity.py
"""

import sys

sys.path.insert(0, "..")

from pnet_py.ethernet import EthAddr, build_eth_header, parse_eth_header, ETHERTYPE_PROFINET
from pnet_py.rt_cyclic import (
    CyclicFrame,
    LAYOUT_CONTROLLER_TO_PLANT,
    LAYOUT_PLANT_TO_CONTROLLER,
    build_process_data,
    parse_process_data,
)
from pnet_py.dcp import build_identify_request, DCPHeader


def test_eth_header_roundtrip():
    dst = EthAddr.from_str("10:d6:57:94:6e:8a")
    src = EthAddr.from_str("10:d6:57:94:6f:d1")
    header = build_eth_header(dst, src, ETHERTYPE_PROFINET, vlan_id=0, pcp=6)
    frame = header + b"PAYLOAD_TESTE"
    pdst, psrc, ethertype, vlan_id, pcp, offset = parse_eth_header(frame)
    assert str(pdst) == str(dst), (pdst, dst)
    assert str(psrc) == str(src)
    assert ethertype == ETHERTYPE_PROFINET
    assert vlan_id == 0
    assert pcp == 6
    assert frame[offset:] == b"PAYLOAD_TESTE"
    print("OK: eth header roundtrip (com VLAN)")


def test_sdu_matches_real_capture_hexdump():
    """
    Reproduz exatamente o frame 1 de baseline_intel_hw.pcap (Plant -> Controller,
    hex dump fornecido pelo usuário) e confere que build_process_data gera os
    MESMOS bytes para o SDU, e que CyclicFrame.pack gera o MESMO payload PROFINET
    (FrameID+SDU+trailer) byte a byte.
    """
    # payload PROFINET real, a partir do EtherType 0x8892 (exclusive) até o fim do frame:
    # 80 00 | 80 3c b5 93 f9 80 00*34 | 71 c0 35 00
    real_payload_hex = (
        "8000803cb593f9800000000000000000000000000000000000000000000000000000000000000000000071c03500"
    )
    real_payload = bytes.fromhex(real_payload_hex)
    assert len(real_payload) == 2 + 40 + 4, len(real_payload)

    frame = CyclicFrame.unpack(real_payload)
    assert frame.frame_id == 0x8000
    assert frame.cycle_counter == 29120
    assert frame.data_status == 0x35
    assert frame.transfer_status == 0x00

    value, status = parse_process_data(frame.data, LAYOUT_PLANT_TO_CONTROLLER)
    assert abs(value - 0.0221653) < 1e-6, value
    assert status == 0x80

    # Agora o caminho inverso: construir com build_process_data e comparar bytes
    rebuilt_data = build_process_data(value, LAYOUT_PLANT_TO_CONTROLLER, iops=0x80)
    assert rebuilt_data == frame.data, (rebuilt_data.hex(), frame.data.hex())

    rebuilt_frame = CyclicFrame(0x8000, rebuilt_data, 29120, 0x35, 0x00)
    assert rebuilt_frame.pack() == real_payload, (
        rebuilt_frame.pack().hex(),
        real_payload.hex(),
    )
    print("OK: SDU/CyclicFrame (Plant->Controller) reproduz byte-a-byte o hex dump real")


def test_sdu_matches_real_capture_controller_to_plant():
    """
    Mesmo teste, mas para o sentido Controller -> Plant (frame 2 do capture),
    que usa um layout DIFERENTE: REAL primeiro, depois os dois status bytes.
    """
    # payload a partir do EtherType 0x8892 (exclusive): FrameID + SDU(40) + trailer(4)
    real_payload = bytes.fromhex(
        "800039deb3088080000000000000000000000000000000000000000000000000000000000000000000007f003500"
    )
    assert len(real_payload) == 2 + 40 + 4, len(real_payload)

    frame = CyclicFrame.unpack(real_payload)
    assert frame.frame_id == 0x8000
    assert frame.cycle_counter == 0x7F00  # 32512, confirmado via tshark -V
    assert frame.data_status == 0x35
    assert frame.transfer_status == 0x00

    value, status = parse_process_data(frame.data, LAYOUT_CONTROLLER_TO_PLANT)
    assert abs(value - 0.000424765283241868) < 1e-9, value
    assert status == 0x80

    rebuilt_data = build_process_data(value, LAYOUT_CONTROLLER_TO_PLANT, iops=0x80)
    assert rebuilt_data == frame.data, (rebuilt_data.hex(), frame.data.hex())
    print("OK: SDU/CyclicFrame (Controller->Plant) reproduz byte-a-byte o hex dump real")


def test_cyclic_frame_roundtrip():
    data = build_process_data(3.14159, LAYOUT_PLANT_TO_CONTROLLER, iops=0x80)
    frame = CyclicFrame(frame_id=0x8000, data=data, cycle_counter=42, data_status=0x35)
    packed = frame.pack()
    parsed = CyclicFrame.unpack(packed)
    assert parsed.frame_id == 0x8000
    assert parsed.cycle_counter == 42
    assert parsed.data_status == 0x35
    value, iops = parse_process_data(parsed.data, LAYOUT_PLANT_TO_CONTROLLER)
    assert abs(value - 3.14159) < 1e-4
    assert iops == 0x80
    print("OK: cyclic frame roundtrip (FrameID/CycleCounter/REAL/IOPS)")


def test_dcp_identify_request_builds():
    payload = build_identify_request(xid=1234)
    header = DCPHeader.unpack(payload)
    assert header.xid == 1234
    print("OK: DCP identify request monta sem erro (layout a confirmar com captura real)")


def test_frame_id_is_shared_both_directions():
    """
    Confirma a decisão de design após a descoberta na captura real: FrameID
    0x8000 é o MESMO nos dois sentidos (Controller->Plant e Plant->Controller).
    A diferenciação é só pelo MAC de origem -- não pelo FrameID.
    """
    from pnet_py.roles import FRAME_ID_CYCLIC

    assert FRAME_ID_CYCLIC == 0x8000
    print("OK: FrameID 0x8000 compartilhado nos dois sentidos (confirmado por captura)")


def test_control_loop_logic():
    """Valida a lógica de controle/planta isoladamente (sem rede), reproduzindo
    as equações a diferenças do manual (seção 2)."""
    from pnet_py.roles import ControllerNode, PlantNode

    # Não chamamos __init__ completo (que abriria raw socket); testamos só
    # a matemática via instâncias "soltas" simuladas manualmente.
    class FakeCtrl:
        KI_B0 = ControllerNode.KI_B0
        KI_B1 = ControllerNode.KI_B1

        def __init__(self, setpoint):
            self.setpoint = setpoint
            self.u = 0.0
            self.e_prev = 0.0

        def step(self, y):
            e = self.setpoint - y
            self.u = self.u + self.KI_B0 * e + self.KI_B1 * self.e_prev
            self.e_prev = e
            return self.u

    class FakePlant:
        B0, B1 = PlantNode.B0, PlantNode.B1
        A1, A2 = PlantNode.A1, PlantNode.A2

        def __init__(self):
            self.y1 = self.y2 = self.u1 = self.u2 = 0.0

        def step(self, u):
            y = self.A1 * self.y1 - self.A2 * self.y2 + self.B0 * self.u1 + self.B1 * self.u2
            self.y2, self.y1 = self.y1, y
            self.u2, self.u1 = self.u1, u
            return y

    ctrl = FakeCtrl(setpoint=1.0)
    plant = FakePlant()
    y = 0.0
    for _ in range(500):
        u = ctrl.step(y)
        y = plant.step(u)

    # Malha estável com setpoint 1.0 deve convergir para perto de 1.0
    assert abs(y - 1.0) < 0.05, f"malha não convergiu: y={y}"
    print(f"OK: malha de controle converge (y final = {y:.4f}, esperado ~1.0)")


if __name__ == "__main__":
    test_eth_header_roundtrip()
    test_sdu_matches_real_capture_hexdump()
    test_sdu_matches_real_capture_controller_to_plant()
    test_cyclic_frame_roundtrip()
    test_dcp_identify_request_builds()
    test_frame_id_is_shared_both_directions()
    test_control_loop_logic()
    print("\nTodos os testes de sanidade passaram.")
