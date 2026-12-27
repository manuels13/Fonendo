from ipaddress import ip_network

import pytest

from icsagent.inventory import build
from icsagent.inventory.assets import Assets
from tests.fixtures.captures import capture, conversation, modbus

OFFICE, JUMP, MASTER, PLC = "192.168.1.5", "172.16.0.5", "10.0.0.9", "10.0.0.20"
ZONES = Assets(
    zones={
        ip_network("192.168.1.0/24"): "IT",
        ip_network("172.16.0.0/24"): "DMZ",
        ip_network("10.0.0.0/24"): "OT",
        ip_network("10.9.0.0/24"): "Seguridad",
    }
)


def use(src: str, dst: str, port: int, *protocols: str, **changes) -> dict:
    return conversation(f"{src}:50000", f"{dst}:{port}", protocols=list(protocols), **changes)


def observed(*conversations, records=(), assets=None) -> list[dict]:
    return build(capture(conversations, records), assets)["observations"]


def kinds(*conversations, **options) -> list[str]:
    return [item["type"] for item in observed(*conversations, **options)]


CONTROL = use(MASTER, PLC, 102, "tpkt", "cotp", "s7comm", first_frame=3)


def test_remote_access_to_the_supervisory_host():
    remote = use(OFFICE, MASTER, 3389, "tpkt", "cotp", "tls", first_frame=30)

    assert observed(CONTROL, remote) == [
        {
            "type": "remote_access_to_supervisory",
            "source_ip": OFFICE,
            "target_ip": MASTER,
            "oriented": True,
            "service": "rdp",
            "transport": "tcp",
            "port": 3389,
            "source_zone": None,
            "target_zone": None,
            "answered": True,
            "evidence": [
                {"fact": "connection", "ip": OFFICE, "frame": 30},
                {"fact": "supervisory", "ip": MASTER, "frame": 3},
            ],
        }
    ]


@pytest.mark.parametrize(
    ("port", "protocols"), [(22, ["ssh"]), (23, ["telnet"]), (5900, ["vnc"]), (3389, ["rdp"])]
)
def test_every_remote_access_service_counts(port, protocols):
    assert kinds(CONTROL, use(OFFICE, MASTER, port, *protocols)) == ["remote_access_to_supervisory"]


@pytest.mark.parametrize(
    "remote",
    [
        use(OFFICE, PLC, 22, "ssh"),  # el destino no supervisa
        use(MASTER, OFFICE, 22, "ssh"),  # sale del supervisor, no entra
        use(OFFICE, MASTER, 445, "nbss", "smb2"),  # no es acceso remoto
        use(OFFICE, MASTER, 3389),  # solo se conoce el puerto
        use(OFFICE, MASTER, 22, "ssh", dst_payload_bytes=0),  # sin respuesta
    ],
)
def test_other_connections_are_not_remote_access(remote):
    assert kinds(CONTROL, remote) == []


@pytest.mark.parametrize(
    ("port", "protocols", "label"),
    [(554, ["rtsp"], "camera"), (631, ["ipp"], "printer"), (5060, ["sip"], "voip")],
)
def test_device_that_should_not_control(port, protocols, label):
    device = use(OFFICE, "10.0.0.66", port, *protocols, first_frame=5)
    control = use("10.0.0.66", PLC, 44818, "enip", first_frame=8)

    (item,) = observed(device, control)

    assert item["type"] == "unexpected_control_client"
    assert item["evidence"] == [
        {"fact": "connection", "ip": "10.0.0.66", "frame": 8},
        {"fact": label, "ip": "10.0.0.66", "frame": 5},
    ]


def test_camera_that_does_not_control_is_not_observed():
    assert kinds(use(OFFICE, "10.0.0.66", 554, "rtsp"), CONTROL) == []


def test_unanswered_order_from_a_camera_still_counts():
    camera = use(OFFICE, "10.0.0.66", 554, "rtsp")
    order = use("10.0.0.66", PLC, 502, "modbus", dst_payload_bytes=0)
    record = modbus("10.0.0.66:50000", f"{PLC}:502", request=True)

    (item,) = observed(camera, order, records=[record])

    assert (item["type"], item["answered"]) == ("unexpected_control_client", False)


@pytest.mark.parametrize(
    ("conversations", "expected"),
    [
        ([use(OFFICE, JUMP, 443, "tls")], []),
        ([use(JUMP, PLC, 443, "tls")], []),
        ([use(OFFICE, PLC, 443, "tls")], ["it_ot_direct"]),
        ([use(PLC, OFFICE, 443, "tls")], ["it_ot_direct"]),
        ([use(OFFICE, PLC, 5026)], ["it_ot_direct"]),
        ([use(OFFICE, PLC, 443, dst_payload_bytes=0)], []),
        ([use(JUMP, PLC, 502, "modbus")], ["cross_zone_control"]),
        ([use(OFFICE, PLC, 502, "modbus")], ["cross_zone_control", "it_ot_direct"]),
        ([use("10.9.0.4", PLC, 502, "modbus")], ["cross_zone_control"]),
        ([use("8.8.8.8", PLC, 502, "modbus")], []),  # sin zona declarada no se afirma nada
        ([use(MASTER, PLC, 502, "modbus")], []),
    ],
)
def test_traffic_between_zones(conversations, expected):
    assert kinds(*conversations, assets=ZONES) == expected


def test_without_zones_there_is_no_zone_observation():
    assert kinds(use(OFFICE, PLC, 502, "modbus")) == []


def test_order_between_zones_counts_without_knowing_the_server():
    peers = conversation(
        f"{OFFICE}:47808",
        f"{PLC}:47808",
        transport="udp",
        protocols=["bvlc", "bacnet"],
        syn_seen=None,
        syn_ack_seen=None,
    )

    items = observed(peers, assets=ZONES)

    assert [(i["type"], i["oriented"]) for i in items] == [
        ("cross_zone_control", False),
        ("it_ot_direct", False),
    ]
    zones = {items[0]["source_ip"]: items[0]["source_zone"]}
    zones[items[0]["target_ip"]] = items[0]["target_zone"]
    assert zones == {OFFICE: "IT", PLC: "OT"}


def without_direction(first: str, second: str, port: int, protocol: str, **changes) -> dict:
    changes = {"syn_seen": False, "syn_ack_seen": False, "protocols": [protocol], **changes}
    return conversation(f"{first}:{port}", f"{second}:{port}", **changes)


def test_remote_access_needs_to_know_who_connects():
    # Sin sentido conocido se ordenan por dirección: el supervisor queda como destino.
    assert kinds(CONTROL, without_direction("10.0.0.1", MASTER, 22, "ssh")) == []


def test_unexpected_client_needs_to_know_who_connects():
    camera = use(OFFICE, "10.0.0.1", 554, "rtsp")
    peers = without_direction("10.0.0.1", PLC, 47808, "bacnet", transport="udp")

    assert kinds(camera, peers) == []


def test_known_port_alone_is_not_an_industrial_protocol():
    assert kinds(use(JUMP, PLC, 502), assets=ZONES) == []
