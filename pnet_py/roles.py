"""
Papéis de alto nível para os nós mininet-sec: Controller e Device.

Equivalente conceitual: a camada de aplicação que no p-net real fica em
cima da FSM de CMINA/CMRPC (aqui simplificada, sem handshake de AR via
RPC — assumimos que PPM/CPM já estão "conectados" com FrameID fixo,
o que é razoável para emular o tráfego cíclico de um AR já estabelecido,
que é o alvo do ataque MitM descrito no manual).

Se o seu experimento também precisar emular o estabelecimento de AR
(handshake RPC sobre UDP) antes do cíclico começar, isso é a próxima
camada a portar (pf_cmrpc.c / pf_cmdev.c) — não incluída aqui por ser
fora do escopo que você definiu (RT cíclico + DCP).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from .ethernet import EthAddr, RawEthSocket
from .ppm_cpm import ConsumerProtocolMachine, CPMConfig, ProviderProtocolMachine, PPMConfig
from .rt_cyclic import (
    CyclicFrame,
    LAYOUT_CONTROLLER_TO_PLANT,
    LAYOUT_PLANT_TO_CONTROLLER,
    build_process_data,
    parse_process_data,
)

# FrameID confirmado via captura real (baseline_intel_hw.pcap, frames 1 e 2):
# AMBOS os sentidos usam FrameID 0x8000. A direção é identificada pelo MAC
# de origem (é por isso que o decoder Lua de vocês usa eth.src para inferir
# 'Direction', e não o FrameID). Isso tem uma implicação importante: como
# PPM/CPM compartilham o mesmo FrameID nos dois sentidos, o CPM TEM que
# filtrar também pelo MAC de origem esperado (peer_mac) -- caso contrário,
# como um socket AF_PACKET normalmente também recebe os próprios pacotes
# que a interface envia (loopback local), o nó processaria os próprios
# frames que ele mesmo manda como se fossem do peer. Ver CPMConfig.peer_mac
# em ppm_cpm.py.
FRAME_ID_CYCLIC = 0x8000


@dataclass
class ProcessState:
    """Estado de processo compartilhado entre PPM (o que eu envio) e lógica local."""

    value: float = 0.0
    lock: threading.Lock = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.lock is None:
            self.lock = threading.Lock()

    def set(self, v: float):
        with self.lock:
            self.value = v

    def get(self) -> float:
        with self.lock:
            return self.value


class PnetNode:
    """
    Classe base: um nó com uma interface, um PPM (envia) e um CPM (recebe).

    PLC_CONTROLLER e PLC_PLANT diferem apenas em: quem é dst/src de cada
    FrameID, e na lógica de processo (controlador PI vs planta/motor CC).
    """

    def __init__(
        self,
        ifname: str,
        my_mac: str,
        peer_mac: str,
        tx_frame_id: int,
        rx_frame_id: int,
        tx_layout,
        rx_layout,
        period_s: float = 0.002,
        watchdog_s: float = 0.006,
    ):
        self.eth = RawEthSocket(ifname)
        self.tx_state = ProcessState(0.0)
        self.rx_state = ProcessState(0.0)
        self.rx_valid = threading.Event()
        self._rx_layout = rx_layout

        self.ppm = ProviderProtocolMachine(
            eth=self.eth,
            config=PPMConfig(
                frame_id=tx_frame_id,
                dst_mac=EthAddr.from_str(peer_mac),
                src_mac=EthAddr.from_str(my_mac),
                period_s=period_s,
            ),
            get_process_data=lambda: build_process_data(self.tx_state.get(), tx_layout),
        )
        self.cpm = ConsumerProtocolMachine(
            eth=self.eth,
            config=CPMConfig(
                frame_id=rx_frame_id,
                peer_mac=EthAddr.from_str(peer_mac),  # essencial: mesmo FrameID nos 2 sentidos
                watchdog_s=watchdog_s,
            ),
            on_data=self._on_rx,
            on_watchdog_timeout=self._on_watchdog_timeout,
        )

    def _on_rx(self, frame: CyclicFrame):
        value, _iops = parse_process_data(frame.data, self._rx_layout)
        self.rx_state.set(value)
        self.rx_valid.set()

    def _on_watchdog_timeout(self):
        # Ponto de extensão: logar/alertar perda de comunicação (relevante
        # para avaliar O4 do manual — continuidade da malha sob ataque).
        self.rx_valid.clear()

    def start(self):
        self.cpm.start()
        self.ppm.start()

    def stop(self):
        self.ppm.stop()
        self.cpm.stop()
        self.eth.close()


class ControllerNode(PnetNode):
    """
    PLC_CONTROLLER: executa o PI discreto (C(z) do manual) e envia 'u'
    ao device, recebendo 'y' de volta.
    """

    # Coeficientes do PI discreto do manual (Ts = 20 ms nominal do bloco,
    # mas aqui o ciclo de ENVIO de rede é 2 ms -- ver nota sobre as duas
    # escalas de tempo na seção 3 do manual: controle_cycle != network_cycle).
    KI_B0 = 0.1701
    KI_B1 = -0.1673

    def __init__(self, ifname: str, my_mac: str, peer_mac: str, setpoint: float = 1.0, **kw):
        super().__init__(
            ifname,
            my_mac,
            peer_mac,
            tx_frame_id=FRAME_ID_CYCLIC,
            rx_frame_id=FRAME_ID_CYCLIC,
            tx_layout=LAYOUT_CONTROLLER_TO_PLANT,  # Controller envia 'u' nesse layout
            rx_layout=LAYOUT_PLANT_TO_CONTROLLER,  # e recebe 'y' no layout do Plant
            **kw,
        )
        self.setpoint = setpoint
        self._u = 0.0
        self._e_prev = 0.0
        self._control_lock = threading.Lock()

    def control_step(self):
        """Chame isto a 20 ms (ou na cadência de controle desejada) numa
        thread separada; PPM continua enviando a 2 ms com o último 'u'."""
        y = self.rx_state.get()
        e = self.setpoint - y
        with self._control_lock:
            self._u = self._u + self.KI_B0 * e + self.KI_B1 * self._e_prev
            self._e_prev = e
            self.tx_state.set(self._u)


class PlantNode(PnetNode):
    """
    PLC_PLANT: emula o motor CC G(z) do manual, recebendo 'u' do controller
    e enviando 'y' de volta.
    """

    # Coeficientes de G(z) do manual
    B0, B1 = 0.3379, 0.2793
    A1, A2 = 1.5462, 0.5646

    def __init__(self, ifname: str, my_mac: str, peer_mac: str, **kw):
        super().__init__(
            ifname,
            my_mac,
            peer_mac,
            tx_frame_id=FRAME_ID_CYCLIC,
            rx_frame_id=FRAME_ID_CYCLIC,
            tx_layout=LAYOUT_PLANT_TO_CONTROLLER,  # Plant envia 'y' nesse layout
            rx_layout=LAYOUT_CONTROLLER_TO_PLANT,  # e recebe 'u' no layout do Controller
            **kw,
        )
        self._y1 = 0.0  # y[k-1]
        self._y2 = 0.0  # y[k-2]
        self._u1 = 0.0  # u[k-1]
        self._u2 = 0.0  # u[k-2]
        self._plant_lock = threading.Lock()

    def plant_step(self):
        """Chame a 20 ms (cadência do bloco de planta no manual)."""
        u = self.rx_state.get()
        with self._plant_lock:
            y = self.A1 * self._y1 - self.A2 * self._y2 + self.B0 * self._u1 + self.B1 * self._u2
            self._y2, self._y1 = self._y1, y
            self._u2, self._u1 = self._u1, u
        self.tx_state.set(y)
