import pytest

from icsagent.detection import build
from icsagent.inventory import build as build_inventory
from tests.fixtures.captures import capture
from tests.test_detection import coverage, detect, found
from tests.test_detection_access import without_direction
from tests.test_links import tls_message
from tests.test_observations import JUMP, MASTER, OFFICE, PLC, use

PLC_2 = "10.0.0.21"


def judged(rule: str, *conversations) -> list[dict]:
    return found(detect(conversations=list(conversations)), rule)


def test_industrial_protocols_in_the_clear_are_one_finding_each():
    enip, s7 = judged(
        "cleartext_control",
        use(MASTER, PLC_2, 102, "s7comm", first_frame=9),
        use(MASTER, PLC, 102, "s7comm", first_frame=7),
        use(JUMP, PLC, 102, "s7comm", first_frame=8),
        use(JUMP, PLC, 102, "s7comm", first_frame=20),
        use(MASTER, PLC, 44818, "enip", first_frame=3),
    )

    assert (s7["severity"], s7["status"], s7["techniques"]) == ("low", "confirmed", [])
    assert (s7["source_ip"], s7["target_ips"]) == (None, [PLC, PLC_2])
    assert s7["details"] == {"service": "s7comm"}
    assert (s7["count"], s7["evidence"]) == (4, [7, 8, 9])
    assert (enip["details"], enip["evidence"]) == ({"service": "enip"}, [3])


def test_both_ends_are_exposed_when_the_server_is_unknown():
    (finding,) = judged("cleartext_control", without_direction(MASTER, PLC))

    assert finding["target_ips"] == [MASTER, PLC]


@pytest.mark.parametrize(
    "conversation",
    [
        use(MASTER, PLC, 80, "http"),  # en claro, pero no es industrial
        use(MASTER, PLC, 802, "tls", "modbus"),  # cifrado
        use(MASTER, PLC, 102),  # solo se conoce el puerto
    ],
)
def test_traffic_that_is_not_cleartext_control(conversation):
    s7 = use(MASTER, PLC_2, 102, "s7comm")

    assert [f["details"] for f in judged("cleartext_control", s7, conversation)] == [
        {"service": "s7comm"}
    ]


@pytest.mark.parametrize(("port", "service"), [(23, "telnet"), (21, "ftp")])
def test_password_in_the_clear(port, service):
    (finding,) = judged(
        "cleartext_login",
        use(OFFICE, PLC, port, service, first_frame=9),
        use(MASTER, PLC, port, service, first_frame=4),
        use(MASTER, PLC, port, service, first_frame=6),
    )

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC])
    assert finding["details"] == {"service": service, "clients": [MASTER, OFFICE]}
    assert (finding["count"], finding["evidence"]) == (3, [4, 9])


def test_each_server_and_service_is_a_different_finding():
    conversations = [
        use(OFFICE, PLC, 23, "telnet"),
        use(OFFICE, PLC, 21, "ftp"),
        use(OFFICE, PLC_2, 23, "telnet"),
    ]

    assert len(judged("cleartext_login", *conversations)) == 3


@pytest.mark.parametrize(
    "conversation",
    [
        use(OFFICE, PLC, 22, "ssh"),
        use(OFFICE, PLC, 23),
        use(OFFICE, PLC, 990, "tls", "ftp"),
        use(OFFICE, PLC, 23, "telnet", dst_payload_bytes=0),
    ],
)
def test_connections_without_a_password_in_the_clear(conversation):
    assert judged("cleartext_login", conversation) == []


def tls(*versions: str | None, target: str = PLC) -> dict:
    """Una conversación por versión, desde el puerto 443 del mismo servidor."""
    conversations, messages = [], []
    for stream, version in enumerate(versions):
        conversations.append(use(OFFICE, target, 443, "tls", stream=stream))
        if version:
            ends = f"{target}:443", f"{OFFICE}:50000"
            hello = {"handshake_type": 2, "handshake_version": version, "frame": 10 + stream}
            messages.append(tls_message(*ends, tcp_stream=stream, **hello))
            messages.append(tls_message(*ends, tcp_stream=stream, frame=90, handshake_type=11))
    document = capture(conversations, tls=messages)
    return build(document, build_inventory(document))


@pytest.mark.parametrize(
    ("code", "name"), [("0x0300", "SSL 3.0"), ("0x0301", "TLS 1.0"), ("0x0302", "TLS 1.1")]
)
def test_old_tls(code, name):
    (finding,) = found(tls(code, code), "old_tls")

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC])
    assert finding["details"] == {"version": name, "port": 443, "clients": [OFFICE]}
    # El paquete en que el servidor elige la versión.
    assert (finding["count"], finding["evidence"]) == (2, [10, 11])


def test_each_old_version_is_a_different_finding():
    findings = found(tls("0x0301", "0x0302", "0x0303"), "old_tls")

    assert [item["details"]["version"] for item in findings] == ["TLS 1.0", "TLS 1.1"]


def test_current_tls_is_not_a_finding():
    result = tls("0x0303", None)

    assert found(result, "old_tls") == []
    assert coverage(result, "old_tls") == ("checked", None)


def test_tls_without_a_visible_version_is_not_checked():
    state, reason = coverage(tls(None), "old_tls")

    assert (state, reason) == ("not_checked", "no se ve negociar ninguna versión de TLS")


def test_connections_that_could_not_be_read_in_full():
    (finding,) = judged(
        "incomplete_audit",
        use(MASTER, PLC, 502, undissected=True, stream=5, first_frame=8),
        use(MASTER, PLC, 502, undissected=True, stream=4, first_frame=6),
        use(MASTER, PLC_2, 502, undissected=False, stream=6),
    )

    assert (finding["severity"], finding["status"]) == ("low", "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (MASTER, [PLC])
    assert finding["details"] == {"source_count": 1, "tcp_streams": [4, 5]}
    assert (finding["count"], finding["evidence"]) == (2, [6, 8])


def test_connections_that_could_not_be_read_are_one_finding_per_target():
    # Con direcciones de origen falsas, una por conexión, habría miles.
    (finding,) = judged(
        "incomplete_audit",
        *(
            use(f"192.168.7.{number}", PLC, 502, undissected=True, stream=number)
            for number in range(1, 31)
        ),
    )

    assert finding["source_ip"] is None
    assert finding["details"] == {"source_count": 30, "tcp_streams": list(range(1, 11))}
    assert finding["count"] == 30


def test_incomplete_audit_is_checked_even_if_no_modbus_was_read():
    def state(undissected):
        result = detect(conversations=[use(MASTER, PLC, 502, undissected=undissected)])
        return coverage(result, "incomplete_audit")

    assert state(True) == state(False) == ("checked", None)
    assert state(None) == ("not_checked", "no hay conexiones Modbus")


def test_connection_that_breaks_the_modbus_format():
    # Quien lo rompe es el equipo, al responder.
    result = detect(
        conversations=[
            use(MASTER, PLC, 502, undissected=True, stream=5, dst_malformed_frame=8),
            use(MASTER, PLC, 502, undissected=True, stream=4, dst_malformed_frame=6),
        ]
    )

    (finding,) = found(result, "malformed_modbus")
    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == []
    assert (finding["source_ip"], finding["target_ips"]) == (PLC, [MASTER])
    assert finding["details"] == {"source_count": 1, "tcp_streams": [4, 5]}
    assert (finding["count"], finding["evidence"]) == (2, [6, 8])
    # Ya se sabe por qué no se pudo leer: no se dice dos veces.
    assert found(result, "incomplete_audit") == []
    assert coverage(result, "rogue_master")[0] != "checked"


def test_each_side_that_breaks_the_format_is_named():
    conversations = [
        use(MASTER, PLC, 502, undissected=True, src_malformed_frame=6, dst_malformed_frame=8)
    ]

    findings = found(detect(conversations=conversations), "malformed_modbus")

    assert [(item["source_ip"], item["target_ips"], item["evidence"]) for item in findings] == [
        (MASTER, [PLC], [6]),
        (PLC, [MASTER], [8]),
    ]


def test_unread_connection_without_a_broken_format_is_only_incomplete():
    result = detect(conversations=[use(MASTER, PLC, 502, undissected=True)])

    assert found(result, "malformed_modbus") == []
    assert len(found(result, "incomplete_audit")) == 1
