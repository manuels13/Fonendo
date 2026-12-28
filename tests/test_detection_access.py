from dataclasses import replace

import pytest

from icsagent.inventory.assets import Assets
from tests.test_detection import coverage, detect, found
from tests.test_observations import CONTROL, JUMP, MASTER, OFFICE, PLC, ZONES, use

PLC_2 = "10.0.0.21"
CAMERA = "10.0.0.66"
ONLY_MASTER = Assets(authorized_masters=[MASTER])


def judged(rule: str, *conversations, assets=None) -> list[dict]:
    return found(detect(conversations=list(conversations), assets=assets), rule)


def without_direction(first: str, second: str, **changes) -> dict:
    peers = use(first, second, 47808, "bvlc", "bacnet", transport="udp", syn_seen=None)
    return peers | {"src_port": 47808, "syn_ack_seen": None} | changes


def test_remote_access_to_the_supervisory_host():
    (finding,) = judged(
        "remote_access_to_supervisory", CONTROL, use(OFFICE, MASTER, 3389, "rdp", first_frame=30)
    )

    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == ["T0886"]
    assert (finding["source_ip"], finding["target_ips"]) == (OFFICE, [MASTER])
    assert finding["details"] == {"services": ["rdp"], "ports": [3389]}
    assert (finding["count"], finding["evidence"]) == (1, [30])


def test_each_service_is_a_different_finding():
    remote = [use(OFFICE, MASTER, 3389, "rdp"), use(OFFICE, MASTER, 22, "ssh")]

    findings = judged("remote_access_to_supervisory", CONTROL, *remote)

    assert [item["details"]["services"] for item in findings] == [["rdp"], ["ssh"]]


def test_remote_access_to_a_control_device():
    control = [CONTROL, use(MASTER, PLC_2, 102, "s7comm")]
    remote = [
        use(OFFICE, PLC_2, 23, "telnet", first_frame=12),
        use(OFFICE, PLC, 23, "telnet", first_frame=15),
    ]

    (finding,) = judged("remote_access_to_control_device", *control, *remote)

    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == ["T0886"]
    assert (finding["source_ip"], finding["target_ips"]) == (OFFICE, [PLC, PLC_2])
    assert finding["details"] == {"services": ["telnet"], "ports": [23]}
    assert (finding["count"], finding["evidence"]) == (2, [12, 15])


@pytest.mark.parametrize(
    "remote",
    [
        use(OFFICE, "10.0.0.77", 22, "ssh"),  # no se sabe qué es el destino
        use(PLC, OFFICE, 22, "ssh"),  # sale del equipo de control
        use(OFFICE, PLC, 80, "http"),
        use(OFFICE, PLC, 22),  # solo se conoce el puerto
        use(OFFICE, PLC, 22, "ssh", dst_payload_bytes=0),
        use("10.0.0.1", PLC, 22, "ssh", src_port=22, syn_seen=False, syn_ack_seen=False),
    ],
)
def test_other_connections_are_not_remote_access(remote):
    assert judged("remote_access_to_control_device", CONTROL, remote) == []


def test_equipment_that_supervises_and_controls_is_reported_once():
    both = use("10.0.0.5", MASTER, 102, "s7comm")
    result = detect(conversations=[CONTROL, both, use(OFFICE, MASTER, 22, "ssh")])

    assert len(found(result, "remote_access_to_supervisory")) == 1
    assert found(result, "remote_access_to_control_device") == []


def test_camera_that_controls():
    (finding,) = judged(
        "unexpected_control_client",
        use(OFFICE, CAMERA, 554, "rtsp"),
        use(CAMERA, PLC, 44818, "enip", first_frame=8),
    )

    assert (finding["severity"], finding["status"]) == ("high", "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (CAMERA, [PLC])
    assert (finding["techniques"], finding["evidence"]) == ([], [8])


@pytest.mark.parametrize(("source", "severity"), [(OFFICE, "high"), (JUMP, "medium")])
def test_control_between_zones(source, severity):
    (finding,) = judged("cross_zone_control", use(source, PLC, 102, "s7comm"), assets=ZONES)

    assert (finding["severity"], finding["status"]) == (severity, "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (source, [PLC])


def test_control_between_zones_without_knowing_who_starts():
    first, second = [
        judged("cross_zone_control", without_direction(*ends), assets=ZONES)
        for ends in ((OFFICE, PLC), (JUMP, PLC))
    ]

    # No se señala a ninguno de los dos como origen.
    assert (first[0]["source_ip"], first[0]["target_ips"]) == (None, [PLC, OFFICE])
    assert first[0]["severity"] == "high"
    assert second[0]["severity"] == "medium"


def test_ot_ordering_to_it_is_not_as_serious():
    (finding,) = judged("cross_zone_control", use(PLC, OFFICE, 102, "s7comm"), assets=ZONES)

    assert finding["severity"] == "medium"


def test_direct_traffic_between_it_and_ot_is_a_single_finding():
    (finding,) = judged(
        "it_ot_direct",
        use(OFFICE, PLC, 443, "tls", first_frame=7),
        use("192.168.1.6", PLC_2, 5026, first_frame=5),
        use(OFFICE, JUMP, 443, "tls"),
        assets=ZONES,
    )

    assert (finding["severity"], finding["status"]) == ("high", "confirmed")
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC, PLC_2])
    assert finding["details"] == {
        "sources": [OFFICE, "192.168.1.6"],
        "services": ["https"],
        "ports": [443, 5026],
    }
    assert (finding["count"], finding["evidence"]) == (2, [5, 7])


def test_direct_traffic_with_a_single_origin_names_it():
    known = use(OFFICE, PLC, 443, "tls")

    def ends(*conversations):
        (finding,) = judged("it_ot_direct", *conversations, assets=ZONES)
        return finding["source_ip"], finding["details"]["sources"], finding["target_ips"]

    assert ends(known) == (OFFICE, [OFFICE], [PLC])
    # Si de otra conexión no se sabe quién la inició, no hay un único origen.
    unknown = without_direction("192.168.1.6", PLC_2)
    assert ends(known, unknown) == (None, [OFFICE], [PLC, PLC_2, "192.168.1.6"])


def test_control_from_another_subnet():
    (finding,) = judged(
        "control_from_other_subnet",
        use(OFFICE, PLC, 102, "s7comm", first_frame=6),
        use(OFFICE, PLC_2, 102, "s7comm", first_frame=9),
        use(MASTER, PLC, 102, "s7comm"),
    )

    assert (finding["severity"], finding["status"]) == ("low", "unconfirmed")
    assert finding["techniques"] == []
    assert (finding["source_ip"], finding["target_ips"]) == (OFFICE, [PLC, PLC_2])
    assert finding["details"] == {"services": ["s7comm"], "ports": [102], "assumed_subnets": True}
    assert (finding["count"], finding["evidence"]) == (2, [6, 9])


def test_control_from_another_declared_subnet():
    # Dos subredes de la misma zona.
    zones = {**ZONES.zones, **{net: "OT" for net in ZONES.zones}}
    conversation = use(OFFICE, PLC, 102, "s7comm")

    def judge(assets):
        (finding,) = judged("control_from_other_subnet", conversation, assets=assets)
        return finding["severity"], finding["status"]

    assert judge(Assets(zones=zones)) == ("medium", "unconfirmed")
    assert judge(Assets(zones=zones, authorized_masters=[MASTER])) == ("medium", "confirmed")


@pytest.mark.parametrize(
    "assets",
    [Assets(authorized_masters=[OFFICE]), Assets(engineering_stations=[OFFICE])],
)
def test_authorized_equipment_may_come_from_another_subnet(assets):
    order = use(OFFICE, PLC, 102, "s7comm")

    assert judged("control_from_other_subnet", order, assets=assets) == []
    assert len(judged("control_from_other_subnet", order, assets=ONLY_MASTER)) == 1


def test_authorized_equipment_without_knowing_who_starts():
    peers = without_direction(OFFICE, PLC)

    assert judged("control_from_other_subnet", peers)[0]["source_ip"] is None
    assert (
        judged("control_from_other_subnet", peers, assets=Assets(authorized_masters=[OFFICE])) == []
    )


@pytest.mark.parametrize("changes", [[80, "http"], [102]])
def test_other_protocols_may_come_from_another_subnet(changes):
    port, *protocols = changes

    other = use(OFFICE, PLC, port, *protocols)

    assert judged("control_from_other_subnet", CONTROL, other) == []


def test_change_of_zone_is_not_reported_again_as_a_change_of_subnet():
    result = detect(conversations=[use(JUMP, PLC, 102, "s7comm")], assets=ZONES)

    assert len(found(result, "cross_zone_control")) == 1
    assert found(result, "control_from_other_subnet") == []


def test_zone_rules_need_zones():
    order = use(OFFICE, PLC, 102, "s7comm")
    network, *_ = ZONES.zones
    without_ot = replace(ZONES, zones={n: z for n, z in ZONES.zones.items() if z != "OT"})

    def state(rule, assets):
        return coverage(detect(conversations=[order], assets=assets), rule)

    assert state("cross_zone_control", None) == ("not_checked", "no se declararon dos zonas")
    assert state("cross_zone_control", Assets(zones={network: "IT"}))[0] == "not_checked"
    assert state("cross_zone_control", without_ot) == ("checked", None)
    assert state("it_ot_direct", None) == ("not_checked", "no se declararon las zonas IT y OT")
    assert state("it_ot_direct", without_ot)[0] == "not_checked"
    assert state("it_ot_direct", ZONES) == ("checked", None)


@pytest.mark.parametrize(
    "rule", ["cross_zone_control", "control_from_other_subnet", "unexpected_control_client"]
)
def test_control_rules_need_an_industrial_protocol(rule):
    # El puerto 502 por sí solo no demuestra que sea Modbus.
    for conversation in (use(OFFICE, PLC, 80, "http"), use(OFFICE, PLC, 502)):
        state, reason = coverage(detect(conversations=[conversation], assets=ZONES), rule)

        assert (state, reason) == ("not_checked", "no se reconoce ningún protocolo industrial")
