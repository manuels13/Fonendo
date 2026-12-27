from icsagent.ingest import ingest
from icsagent.ingest.tls import records
from tests.fixtures import pcaps
from tests.fixtures.pcaps import client_hello, server_hello, tls_record


def tls(tmp_path, session) -> list[dict]:
    return ingest(pcaps.write(tmp_path / "c.pcap", session))["tls"]


def session_on(port: int) -> pcaps.TcpSession:
    return pcaps.TcpSession(server=("10.0.0.30", port)).handshake()


def test_tls10(tmp_path, tshark):
    session = session_on(443)
    session.request(tls_record(22, 0x0301, client_hello(0x0301)))
    session.response(tls_record(22, 0x0301, server_hello(0x0301)))

    hello, answer = tls(tmp_path, session)

    assert hello == {
        "frame": 4,
        "tcp_stream": 0,
        "src_ip": "10.0.0.9",
        "src_port": 49152,
        "dst_ip": "10.0.0.30",
        "dst_port": 443,
        "content_type": 22,
        "handshake_type": 1,
        "record_version": "0x0301",
        "handshake_version": "0x0301",
        "supported_versions": None,
    }
    assert answer["handshake_type"] == 2
    assert answer["handshake_version"] == "0x0301"


def test_tls13_is_told_apart_from_tls10(tmp_path, tshark):
    session = session_on(443)
    session.request(tls_record(22, 0x0301, client_hello(0x0303, (0x0304, 0x0303))))
    session.response(tls_record(22, 0x0303, server_hello(0x0303, 0x0304)))

    hello, answer = tls(tmp_path, session)

    assert hello["record_version"] == "0x0301"
    assert hello["supported_versions"] == ["0x0304", "0x0303"]
    assert answer["supported_versions"] == ["0x0304"]


def test_non_standard_port(tmp_path, tshark):
    session = session_on(4433).request(tls_record(22, 0x0301, client_hello(0x0303)))

    (hello,) = tls(tmp_path, session)

    assert hello["dst_port"] == 4433


def test_several_records_in_one_segment(tmp_path, tshark):
    session = session_on(443)
    session.request(tls_record(22, 0x0301, client_hello(0x0303)))
    session.response(
        tls_record(22, 0x0303, server_hello(0x0303))
        + tls_record(22, 0x0303, b"\x0e\0\0\0")
        + tls_record(20, 0x0303, b"\x01")
    )

    _, *answer = tls(tmp_path, session)

    kinds = [(r["content_type"], r["handshake_type"], r["handshake_version"]) for r in answer]
    assert kinds == [(22, 2, "0x0303"), (22, 14, None), (20, None, None)]


def test_alert(tmp_path, tshark):
    session = session_on(443)
    session.request(tls_record(22, 0x0301, client_hello(0x0301)))
    session.response(tls_record(21, 0x0301, b"\x02\x46"))

    _, alert = tls(tmp_path, session)

    assert (alert["content_type"], alert["handshake_type"]) == (21, None)


def test_tls_carried_by_udp_is_left_out():
    layers = {
        "frame": {"frame_frame_protocols": "eth:ethertype:ip:udp:quic:tls"},
        "udp": {"udp_udp_stream": "0"},
        "tls": {"tls_tls_handshake_type": "1"},
    }

    assert records(layers) == []
