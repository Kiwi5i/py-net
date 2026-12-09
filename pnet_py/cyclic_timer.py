"""
Temporizador cíclico (equivalente a pf_scheduler.c do p-net, versão userspace).

Python puro não tem garantias de tempo real; isso é uma limitação conhecida
e deve ser documentada no seu relatório. Para minimizar jitter em Linux:
  - Rode o processo com prioridade de tempo real (chrt -f, requer CAP_SYS_NICE
    ou root dentro do namespace do nó mininet).
  - Evite GC pausas longas: considere gc.freeze()/gc.disable() no processo
    cíclico.
  - Use time.perf_counter_ns() (monotônico, alta resolução) e compensação
    de deriva (busy-wait no último trecho em vez de apenas sleep).

Isto NÃO reproduz o determinismo de um RTOS/hardware real (como os PLCs
S7-1200 da bancada, que fazem RT cíclico via switch com PCP 6). Para efeitos
de pesquisa de MitM em mininet-sec isso costuma ser aceitável, mas vale
medir o jitter real (ver 'jitter_stats' abaixo) e reportar.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class JitterStats:
    samples: list[float] = field(default_factory=list)

    def record(self, actual_period_s: float):
        self.samples.append(actual_period_s)

    def summary(self) -> dict:
        if not self.samples:
            return {}
        n = len(self.samples)
        mean = sum(self.samples) / n
        var = sum((s - mean) ** 2 for s in self.samples) / n
        return {
            "n": n,
            "mean_ms": mean * 1000,
            "stddev_ms": var**0.5 * 1000,
            "max_ms": max(self.samples) * 1000,
            "min_ms": min(self.samples) * 1000,
        }


class CyclicTimer:
    """
    Chama `callback()` a cada `period_s` segundos, com compensação de deriva
    (agenda pelo tempo absoluto do próximo tick, não pelo intervalo relativo
    ao término do callback anterior — assim erros não acumulam).
    """

    def __init__(self, period_s: float, callback, busy_wait_margin_s: float = 0.0005):
        self.period_s = period_s
        self.callback = callback
        self.busy_wait_margin_s = busy_wait_margin_s
        self.jitter = JitterStats()
        self._running = False

    def _sleep_until(self, target: float):
        now = time.perf_counter()
        remaining = target - now
        if remaining <= 0:
            return
        if remaining > self.busy_wait_margin_s:
            time.sleep(remaining - self.busy_wait_margin_s)
        # busy-wait no final para reduzir jitter do sleep()
        while time.perf_counter() < target:
            pass

    def run(self, duration_s: float | None = None, stop_flag=None):
        """
        Loop bloqueante. `stop_flag` pode ser um objeto com atributo
        `.stop` (bool) checável por outra thread, ou None.
        """
        self._running = True
        start = time.perf_counter()
        next_tick = start
        last_tick = start
        n = 0
        while self._running:
            if stop_flag is not None and getattr(stop_flag, "stop", False):
                break
            if duration_s is not None and (time.perf_counter() - start) >= duration_s:
                break

            self._sleep_until(next_tick)
            now = time.perf_counter()
            self.jitter.record(now - last_tick)
            last_tick = now

            self.callback(n)
            n += 1
            next_tick += self.period_s

    def stop(self):
        self._running = False
