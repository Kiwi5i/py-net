#!/usr/bin/env python3
"""
Executa o papel PLC_CONTROLLER num nó mininet-sec.

Uso dentro do nó (requer privilégio para raw socket, ex. via `mininet`
que já roda os hosts com as capacidades necessárias, ou root):

    python3 run_controller.py <ifname> <my_mac> <peer_mac> [setpoint]

Exemplo:
    python3 run_controller.py plc1-eth0 10:d6:57:94:6f:d1 10:d6:57:94:6e:8a 1.0
"""

import sys
import threading
import time

sys.path.insert(0, "..")
from pnet_py.roles import ControllerNode  # noqa: E402


def control_loop(node: ControllerNode, period_s: float = 0.020, stop_flag=None):
    """Cadência de controle a 20 ms, separada do envio de rede a 2 ms,
    reproduzindo as 'duas escalas de tempo' descritas no manual."""
    next_t = time.perf_counter()
    while stop_flag is None or not stop_flag.stop:
        node.control_step()
        next_t += period_s
        time.sleep(max(0, next_t - time.perf_counter()))


class StopFlag:
    stop = False


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    ifname, my_mac, peer_mac = sys.argv[1:4]
    setpoint = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0

    node = ControllerNode(ifname, my_mac, peer_mac, setpoint=setpoint)
    node.start()

    stop_flag = StopFlag()
    ctrl_thread = threading.Thread(
        target=control_loop, args=(node, 0.020, stop_flag), daemon=True
    )
    ctrl_thread.start()

    print(f"Controller rodando em {ifname} (my={my_mac}, peer={peer_mac}). Ctrl+C para sair.")
    try:
        while True:
            time.sleep(1)
            print(
                f"u={node.tx_state.get():.4f} y={node.rx_state.get():.4f} "
                f"jitter={node.ppm.jitter_summary}"
            )
    except KeyboardInterrupt:
        stop_flag.stop = True
        node.stop()


if __name__ == "__main__":
    main()
