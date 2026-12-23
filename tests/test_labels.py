import pytest

from icsagent.inventory import build
from tests.fixtures.captures import capture, conversation, modbus

CLIENT = "10.0.0.9:50000"


def labels(ip: str, *conversations, modbus=()) -> list[str]:
    hosts = build(capture(conversations, modbus))["hosts"]
    return [entry["label"] for host in hosts if host["ip"] == ip for entry in host["labels"]]


@pytest.mark.parametrize(
    ("port", "protocols", "expected"),
    [
        (102, ["tpkt", "cotp", "s7comm"], "control_device"),
        (102, ["tpkt", "cotp", "ses", "pres", "mms"], "control_device"),
        (102, ["tpkt", "cotp"], "control_device"),  # S7 moderno: tshark no lee el interior
        (44818, ["enip", "cip"], "control_device"),
        (20000, ["dnp3"], "control_device"),
        (2404, ["iec60870_104", "iec60870_asdu"], "control_device"),
        (9600, ["omron"], "control_device"),
        (5094, ["hart_ip"], "control_device"),
        (2111, ["sick_cola.ascii"], "control_device"),
        (554, ["rtsp"], "camera"),
        (631, ["ipp"], "printer"),
        (9100, [], "printer"),
        (5060, ["sip"], "voip"),
        (1433, ["tds"], "database"),
        (445, ["nbss", "smb2"], "windows"),
        (3389, ["tls"], "windows"),
        (3389, ["tpkt", "cotp"], "windows"),
    ],
)
def test_label_of_a_server(port, protocols, expected):
    use = conversation(CLIENT, f"10.0.0.30:{port}", protocols=protocols)

    assert labels("10.0.0.30", use) == [expected]


@pytest.mark.parametrize("port", [102, 445, 554, 2111, 3389, 44818])
def test_known_port_without_its_protocol_is_not_enough(port):
    use = conversation(CLIENT, f"10.0.0.30:{port}", protocols=[])

    assert labels("10.0.0.30", use) == []


def test_modbus_labels_and_their_evidence():
    plc = "10.0.0.20:502"
    result = build(
        capture(
            [conversation(CLIENT, plc, protocols=["modbus"])],
            [
                modbus(CLIENT, plc, request=True, frame=4),
                modbus(plc, CLIENT, request=False, frame=5),
            ],
        )
    )

    supervisory, device = (host["labels"] for host in result["hosts"])
    assert supervisory == [
        {
            "label": "supervisory",
            "evidence": [{"role": "master", "protocol": "modbus", "port": 502, "frame": 4}],
        }
    ]
    assert device == [
        {
            "label": "control_device",
            "evidence": [{"role": "slave", "protocol": "modbus", "port": 502, "frame": 5}],
        }
    ]


def test_scan_labels_nobody():
    scan = conversation(
        CLIENT, "10.0.0.30:502", src_payload_bytes=0, dst_payload_bytes=0, syn_ack_seen=False
    )

    assert labels("10.0.0.9", scan) == []
    assert labels("10.0.0.30", scan) == []


def test_domain_controller_needs_kerberos_and_ldap():
    kerberos = conversation(CLIENT, "10.0.0.5:88", protocols=["kerberos"])
    ldap = conversation(CLIENT, "10.0.0.5:389", protocols=["ldap"])

    assert labels("10.0.0.5", kerberos) == []
    assert labels("10.0.0.5", kerberos, ldap) == ["domain_controller"]


def test_one_host_can_have_several_labels():
    s7 = conversation(CLIENT, "10.0.0.30:102", protocols=["tpkt", "cotp", "s7comm"])
    desktop = conversation("192.168.1.4:50000", "10.0.0.9:3389", protocols=["tls"])

    assert labels("10.0.0.9", s7, desktop) == ["supervisory", "windows"]


def test_client_of_an_ordinary_service_has_no_label():
    use = conversation(CLIENT, "10.0.0.30:445", protocols=["nbss", "smb"])

    assert labels("10.0.0.9", use) == []
