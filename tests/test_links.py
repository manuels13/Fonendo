import pytest

from icsagent.inventory import build
from tests.fixtures.captures import capture, conversation

CLIENT = "10.0.0.9:50000"


def tls_message(src: str, dst: str, **changes) -> dict:
    src_ip, src_port = src.rsplit(":", 1)
    dst_ip, dst_port = dst.rsplit(":", 1)
    record = {
        "frame": 4,
        "tcp_stream": 0,
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "content_type": 22,
        "handshake_type": None,
        "record_version": "0x0301",
        "handshake_version": None,
        "supported_versions": None,
    }
    record.update(changes)
    return record


def links(*conversations) -> list[dict]:
    return build(capture(conversations))["links"]


def test_repeated_conversations_are_one_link():
    again = [
        conversation(
            f"10.0.0.9:{port}",
            "10.0.1.20:502",
            stream=stream,
            protocols=["modbus"],
            first_frame=frame,
        )
        for stream, (port, frame) in enumerate([(50000, 8), (50001, 3)])
    ]

    assert links(*again) == [
        {
            "source_ip": "10.0.0.9",
            "target_ip": "10.0.1.20",
            "oriented": True,
            "transport": "tcp",
            "port": 502,
            "service": "modbus",
            "recognized_by": "protocol",
            "conversations": 2,
            "answered": True,
            "encrypted": False,
            "crosses_subnet": True,
            "crosses_zone": None,
            "first_frame": 3,
        }
    ]


def test_unanswered_connection_is_kept_as_such():
    scan = conversation(
        CLIENT, "10.0.0.20:502", src_payload_bytes=0, dst_payload_bytes=0, syn_ack_seen=False
    )

    (link,) = links(scan)

    assert (link["answered"], link["encrypted"]) == (False, None)


def test_link_without_direction_says_so():
    peers = conversation(
        "10.0.0.30:47808",
        "10.0.0.20:47808",
        transport="udp",
        protocols=["bvlc", "bacnet", "bacapp"],
        syn_seen=None,
        syn_ack_seen=None,
    )

    (link,) = links(peers)

    assert link["oriented"] is False
    assert (link["source_ip"], link["target_ip"]) == ("10.0.0.20", "10.0.0.30")
    assert (link["service"], link["port"]) == ("bacnet", None)


def test_multicast_is_not_a_link():
    assert links(conversation("10.0.0.9:5355", "224.0.0.252:5355", transport="udp")) == []


@pytest.mark.parametrize(
    ("port", "protocols", "encrypted"),
    [
        (502, ["modbus"], False),
        (102, ["tpkt", "cotp", "s7comm"], False),
        (102, ["tpkt", "cotp"], None),  # S7 moderno puede ir cifrado y no se ve
        (23, ["telnet"], False),
        (1883, ["mqtt"], False),
        (8883, ["tls", "mqtt"], True),
        (443, ["tls"], True),
        (802, ["tls", "modbus"], True),
        (3389, ["tpkt", "cotp", "tls"], True),
        (22, ["ssh"], True),
        (445, ["nbss", "smb2"], None),
        (1433, ["tds", "tls"], None),  # TLS puede proteger solo el inicio de sesión
        (5026, [], None),
    ],
)
def test_encryption(port, protocols, encrypted):
    (link,) = links(conversation(CLIENT, f"10.0.0.30:{port}", protocols=protocols))

    assert link["encrypted"] is encrypted


SERVER = "10.0.0.30:443"
HELLO = tls_message(CLIENT, SERVER, handshake_type=1, handshake_version="0x0303")
ANSWER_10 = tls_message(SERVER, CLIENT, handshake_type=2, handshake_version="0x0301", frame=5)
CLIENT_CCS = tls_message(CLIENT, SERVER, content_type=20)
SERVER_CCS = tls_message(SERVER, CLIENT, content_type=20)
ALERT = tls_message(SERVER, CLIENT, content_type=21)
ANSWER_13 = tls_message(
    SERVER, CLIENT, handshake_type=2, handshake_version="0x0303", supported_versions=["0x0304"]
)


@pytest.mark.parametrize(
    ("messages", "version", "handshake"),
    [
        ([HELLO, ANSWER_10, CLIENT_CCS, SERVER_CCS], "TLS 1.0", "complete"),
        ([HELLO, ANSWER_10, CLIENT_CCS, SERVER_CCS, ALERT], "TLS 1.0", "complete"),
        ([HELLO, ANSWER_10, CLIENT_CCS], "TLS 1.0", "incomplete"),
        ([HELLO, ANSWER_10, CLIENT_CCS, CLIENT_CCS], "TLS 1.0", "incomplete"),
        ([HELLO, ANSWER_10, ALERT], "TLS 1.0", "failed"),
        ([HELLO, ALERT], None, "failed"),
        ([HELLO], None, "incomplete"),
        ([HELLO, ANSWER_13, CLIENT_CCS, SERVER_CCS], "TLS 1.3", "unknown"),
        ([], None, "not_seen"),
    ],
)
def test_tls_version_and_handshake(messages, version, handshake):
    result = build(capture([conversation(CLIENT, SERVER, protocols=["tls"])], tls=messages))

    (session,) = result["tls"]
    assert (session["version"], session["handshake"]) == (version, handshake)
    assert (session["source_ip"], session["target_ip"], session["port"]) == (
        "10.0.0.9",
        "10.0.0.30",
        443,
    )


def test_conversation_without_tls_is_not_listed():
    assert build(capture([conversation(CLIENT, SERVER)]))["tls"] == []


def test_one_answer_is_enough_for_the_link_to_be_answered():
    silent = conversation(CLIENT, "10.0.0.30:443", dst_payload_bytes=0)
    answered = conversation("10.0.0.9:50001", "10.0.0.30:443", stream=1)

    (link,) = links(silent, answered)

    assert link["answered"] is True


def test_last_server_hello_gives_the_version():
    second = tls_message(SERVER, CLIENT, handshake_type=2, handshake_version="0x0303", frame=9)
    talk = conversation(CLIENT, SERVER, protocols=["tls"])

    (session,) = build(capture([talk], tls=[HELLO, ANSWER_10, second]))["tls"]

    assert session["version"] == "TLS 1.2"


def test_tls_inside_udp_is_not_mixed_with_a_tcp_stream():
    quic = conversation(CLIENT, SERVER, transport="udp", protocols=["quic", "tls"])

    assert build(capture([quic], tls=[HELLO]))["tls"] == []
