"""Regenera `tshark_ek.ndjson`, salida real de tshark para probar sin tenerlo instalado.

Uso: python -m tests.fixtures.regenerate
"""

import json
import struct
import tempfile
from pathlib import Path

from icsagent.ingest import runner
from tests.fixtures import pcaps
from tests.fixtures.pcaps import adu, client_hello, server_hello, tls_record

SAVED = Path(__file__).with_name("tshark_ek.ndjson")


def sessions() -> list[pcaps.TcpSession]:
    modbus = pcaps.TcpSession().handshake()
    modbus.request(adu(1, 1, struct.pack(">BHHBHH", 16, 5, 2, 4, 11, 12)))
    modbus.response(adu(1, 1, struct.pack(">BHH", 16, 5, 2)))
    modbus.request(adu(2, 1, struct.pack(">BHH", 5, 9, 0xFF00)))
    modbus.response(adu(2, 1, bytes([0x85, 2])))
    tls = pcaps.TcpSession(client=("10.0.0.9", 50001), server=("10.0.0.30", 443)).handshake()
    tls.request(tls_record(22, 0x0301, client_hello(0x0303, (0x0304,))))
    tls.response(tls_record(22, 0x0303, server_hello(0x0303, 0x0304)))
    return [modbus, tls]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        capture = pcaps.write(Path(folder) / "c.pcap", *sessions())
        packets = list(runner.iter_packets(runner.find_tshark(), capture, [], []))
    SAVED.write_text("".join(json.dumps(p) + "\n" for p in packets), encoding="utf-8")
