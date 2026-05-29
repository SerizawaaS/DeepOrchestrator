from __future__ import annotations
from pathlib import Path
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    rng = np.random.default_rng(42)
    n = 8000
    timestamps = pd.date_range("2026-01-01", periods=n, freq="s")
    protocols = rng.choice(["TCP", "UDP", "ICMP"], size=n, p=[0.72, 0.24, 0.04])
    apps = rng.choice(["web", "dns", "ssh", "mail", "streaming", "vpn"], size=n, p=[.35,.2,.1,.08,.22,.05])
    src_ip = [f"10.{rng.integers(0, 8)}.{rng.integers(0, 64)}.{rng.integers(1, 255)}" for _ in range(n)]
    dst_ip = [f"172.16.{rng.integers(0, 32)}.{rng.integers(1, 255)}" for _ in range(n)]
    src_port = rng.integers(1024, 65535, n)
    dst_port = rng.choice([53, 80, 443, 22, 25, 123, 8080], size=n, p=[.18,.25,.35,.05,.05,.04,.08])
    duration = rng.exponential(2.5, n)
    packets = rng.poisson(25, n) + 1
    bytes_sent = (packets * rng.normal(520, 130, n).clip(80, 1600)).astype(int)
    bytes_received = (packets * rng.normal(470, 150, n).clip(40, 1600)).astype(int)
    latency_ms = rng.normal(55, 15, n).clip(4, 220)
    packet_loss = rng.beta(1, 90, n)

    label = np.zeros(n, dtype=int)
    idx = rng.choice(n, size=int(n * 0.045), replace=False)
    label[idx] = 1
    latency_ms[idx] += rng.normal(150, 40, len(idx)).clip(60, 280)
    packet_loss[idx] += rng.uniform(0.05, 0.32, len(idx))
    bytes_sent[idx] = (bytes_sent[idx] * rng.uniform(2.0, 8.0, len(idx))).astype(int)
    packets[idx] = (packets[idx] * rng.uniform(1.5, 5.0, len(idx))).astype(int)

    df = pd.DataFrame({
        "timestamp": timestamps,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
        "protocol": protocols,
        "application": apps,
        "duration": duration.round(4),
        "packets": packets,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "latency_ms": latency_ms.round(3),
        "packet_loss": packet_loss.round(5),
        "label": label,
    })
    out = ROOT / "data" / "sample_network_traffic.csv"
    out.parent.mkdir(exist_ok=True)
    df.to_csv(out, index=False)
    print(f"Sample dataset written to {out}")


if __name__ == "__main__":
    main()
