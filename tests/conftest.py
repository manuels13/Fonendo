import pytest
from scapy.all import conf

from icsagent.ingest import runner


def _stay_offline(*_):
    raise AssertionError("falta la MAC de destino: scapy la preguntaría en la red real")


# Al montar un paquete sin MAC de destino, scapy envía un ARP para averiguarla.
conf.neighbor.resolve = _stay_offline


@pytest.fixture(scope="session")
def tshark() -> str:
    try:
        return runner.find_tshark()
    except runner.IngestError:
        pytest.skip("tshark no está instalado: se saltan las pruebas de integración")
