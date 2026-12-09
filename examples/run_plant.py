#!/usr/bin/env python3
"""
Executa o papel PLC_PLANT (device, motor CC emulado) num nó mininet-sec.

Uso:
    python3 run_plant.py <ifname> <my_mac> <peer_mac>

Exemplo:
    python3 run_plant.py plc2-eth0 10:d6:57:94:6e:8a 10:d6:57:94:6f:d1
"""

import sys
import threading
import time

sys.path.insert(0, "..")
from pnet_py.roles import PlantNode  # noqa: E402


def plant_loop(node: PlantNode, period_s: float = 0.020, stop_flag=None):
    next_t = time.perf_counter()
    while stop_flag is None or not stop_flag.stop:
        node.plant_step()
        next_t += period_s
        time.sleep(max(0, next_t - time.perf_counter()))


class StopFlag:
    stop = False


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    ifname, my_mac, peer_mac = sys.argv[1:4]

    node = PlantNode(ifname, my_mac, peer_mac)
    node.start()

    stop_flag = StopFlag()
    plant_thread = threading.Thread(
        target=plant_loop, args=(node, 0.020, stop_flag), daemon=True
    )
    plant_thread.start()

    print(f"Plant rodando em {ifname} (my={my_mac}, peer={peer_mac}). Ctrl+C para sair.")
    try:
        while True:
            time.sleep(1)
            print(
                f"y={node.tx_state.get():.4f} u={node.rx_state.get():.4f} "
                f"jitter={node.ppm.jitter_summary}"
            )
    except KeyboardInterrupt:
        stop_flag.stop = True
        node.stop()


if __name__ == "__main__":
    main()
