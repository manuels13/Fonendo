import socket

import pytest
from scapy.all import conf

from fonendo.ingest import runner


def _stay_offline(*_):
    raise AssertionError("falta la MAC de destino: scapy la preguntaría en la red real")


# Al montar un paquete sin MAC de destino, scapy envía un ARP para averiguarla.
conf.neighbor.resolve = _stay_offline


def _no_connections(*_, **__):
    raise AssertionError("ninguna prueba se conecta a la red")


socket.getaddrinfo = socket.socket.connect = socket.socket.connect_ex = _no_connections


@pytest.fixture(scope="session")
def tshark() -> str:
    try:
        return runner.find_tshark()
    except runner.IngestError:
        pytest.skip("tshark no está instalado: se saltan las pruebas de integración")
