"""
PPM (Provider Protocol Machine) e CPM (Consumer Protocol Machine).

Equivalente direto a pf_ppm.c e pf_cpm.c do p-net.

- PPM: dono de um IOCR de saída. A cada ciclo (2 ms na bancada), monta o
  frame cíclico com o dado de processo atual e envia via raw socket.
- CPM: dono de um IOCR de entrada. Recebe frames, valida FrameID/CycleCounter,
  atualiza o dado de processo mais recente, e monitora watchdog (se nenhum
  frame válido chegar dentro do tempo de watchdog, reporta timeout — no
  manual, watchdog relatado de 6 ms, a confirmar no projeto TIA real).

Este módulo não decide QUEM fala com QUEM (isso é responsabilidade de
roles.py, que amarra MACs/FrameIDs de controller e device).
"""

from __future__ import annotations

import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .cyclic_timer import CyclicTimer
from .ethernet import EthAddr, ETHERTYPE_PROFINET, RawEthSocket, build_eth_header, parse_eth_header
from .rt_cyclic import CyclicFrame


@dataclass
class PPMConfig:
    frame_id: int
    dst_mac: EthAddr
    src_mac: EthAddr
    period_s: float = 0.002  # 2 ms, conforme manual da bancada
    vlan_id: Optional[int] = 0
    pcp: int = 6
    data_status: int = 0x35  # baseline relatada no manual; ajuste conforme projeto


class ProviderProtocolMachine:
    """Envia dados cíclicos de processo (ex.: PLC_CONTROLLER -> PLC_PLANT)."""

    def __init__(
        self,
        eth: RawEthSocket,
        config: PPMConfig,
        get_process_data: Callable[[], bytes],
    ):
        self.eth = eth
        self.config = config
        self.get_process_data = get_process_data
        self._cycle_counter = 0
        self._timer = CyclicTimer(config.period_s, self._on_tick)
        self._thread: Optional[threading.Thread] = None

    def _on_tick(self, n: int):
        data = self.get_process_data()
        frame = CyclicFrame(
            frame_id=self.config.frame_id,
            data=data,
            cycle_counter=self._cycle_counter,
            data_status=self.config.data_status,
        )
        eth_header = build_eth_header(
            dst=self.config.dst_mac,
            src=self.config.src_mac,
            ethertype=ETHERTYPE_PROFINET,
            vlan_id=self.config.vlan_id,
            pcp=self.config.pcp,
        )
        self.eth.send(eth_header + frame.pack())
        self._cycle_counter = (self._cycle_counter + 1) & 0xFFFF

    def start(self):
        self._thread = threading.Thread(target=self._timer.run, daemon=True)
        self._thread.start()

    def stop(self):
        self._timer.stop()
        if self._thread:
            self._thread.join(timeout=1.0)

    @property
    def jitter_summary(self) -> dict:
        return self._timer.jitter.summary()


@dataclass
class CPMConfig:
    frame_id: int
    peer_mac: Optional[EthAddr] = None  # essencial quando tx/rx usam o mesmo FrameID
    watchdog_s: float = 0.006  # 6 ms relatado no manual; confirmar no projeto TIA


class ConsumerProtocolMachine:
    """Recebe dados cíclicos de processo e monitora watchdog de comunicação."""

    def __init__(
        self,
        eth: RawEthSocket,
        config: CPMConfig,
        on_data: Callable[[CyclicFrame], None],
        on_watchdog_timeout: Optional[Callable[[], None]] = None,
    ):
        self.eth = eth
        self.config = config
        self.on_data = on_data
        self.on_watchdog_timeout = on_watchdog_timeout
        self._last_rx_time: Optional[float] = None
        self._last_cycle_counter: Optional[int] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def _watch_loop(self):
        self.eth.sock.settimeout(self.config.watchdog_s)
        while self._running:
            try:
                raw = self.eth.recv()
            except TimeoutError:
                if self._last_rx_time is not None and self.on_watchdog_timeout:
                    elapsed = time.perf_counter() - self._last_rx_time
                    if elapsed >= self.config.watchdog_s:
                        self.on_watchdog_timeout()
                continue
            except OSError:
                break

            try:
                _dst, src, ethertype, _vlan, _pcp, offset = parse_eth_header(raw)
            except (IndexError, struct.error):
                continue
            if ethertype != ETHERTYPE_PROFINET:
                continue

            # Filtro essencial: como PROFINET aqui usa o MESMO FrameID nos dois
            # sentidos (confirmado via captura real da bancada), e um raw socket
            # AF_PACKET normalmente também recebe os próprios pacotes que a
            # interface envia, é preciso descartar tudo que não veio do peer
            # esperado -- senão o nó processaria os próprios frames como se
            # fossem dados recebidos.
            if self.config.peer_mac is not None and src.raw != self.config.peer_mac.raw:
                continue

            payload = raw[offset:]
            if len(payload) < 6:
                continue
            frame = CyclicFrame.unpack(payload)
            if frame.frame_id != self.config.frame_id:
                continue

            # Detecta descontinuidade de ciclo (possível perda/duplicação de
            # quadro — relevante para avaliar O4 do manual: continuidade da malha).
            if self._last_cycle_counter is not None:
                expected = (self._last_cycle_counter + 1) & 0xFFFF
                if frame.cycle_counter != expected:
                    pass  # ponto de extensão: contabilizar descontinuidades

            self._last_cycle_counter = frame.cycle_counter
            self._last_rx_time = time.perf_counter()
            self.on_data(frame)

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._watch_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=1.0)
