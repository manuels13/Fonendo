import pytest

from icsagent.ingest import runner


@pytest.fixture(scope="session")
def tshark() -> str:
    try:
        return runner.find_tshark()
    except runner.IngestError:
        pytest.skip("tshark no está instalado: se saltan las pruebas de integración")
