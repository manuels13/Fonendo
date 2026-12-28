"""IP inventadas: fuera del inventario, sin perder ningún equipo real."""

from icsagent.detection import build as detect
from icsagent.inventory import build
from icsagent.inventory.assets import Assets, load
from tests.fixtures.captures import capture, conversation, sender

ATTACKER, PLC, OTHER = "02:00:00:00:00:66", "02:00:00:00:00:20", "02:00:00:00:00:09"
VICTIM = "10.0.0.20"


def attempt(number: int, source: str, mac: str = ATTACKER, **changes) -> dict:
    """Un SYN sin respuesta."""
    options = {
        "stream": number,
        "src_macs": [mac],
        "dst_macs": [PLC],
        "src_packets": 1,
        "dst_packets": 0,
        "src_payload_bytes": 0,
        "dst_payload_bytes": 0,
        "syn_ack_seen": False,
    }
    return conversation(f"{source}:5000", f"{VICTIM}:502", **options | changes)


def flood(*others, real=(), silent=120, assets=None) -> dict:
    fake = [attempt(n, f"10.0.7.{n}") for n in range(120)]
    senders = [sender(ATTACKER, real, silent), sender(PLC, [VICTIM])]
    return build(capture([*fake, *others], senders=senders), assets)


def ips(result: dict) -> list[str]:
    return [host["ip"] for host in result["hosts"]]


def test_forged_addresses_leave_the_inventory():
    result = flood()

    assert ips(result) == [VICTIM]
    assert (result["links"], result["shared_macs"]) == ([], [])
    assert result["forged_addresses"] == [
        {
            "mac": ATTACKER,
            "silent_ips": 120,
            "silent_peak": 120,
            "ips": [],
            "frames": list(range(1, 11)),
        }
    ]
    assert result["meta"]["warnings"] == [
        "IP que parecen inventadas, fuera del inventario: 120",
    ]


def test_threshold():
    assert flood(silent=99)["forged_addresses"] == []
    assert len(ips(flood(silent=99))) == 121
    assert ips(flood(silent=100)) == [VICTIM]


def test_router_with_many_real_addresses():
    clients = [f"10.1.0.{n}" for n in range(200)]
    talks = [conversation(f"{ip}:5000", f"{VICTIM}:502", src_macs=[OTHER]) for ip in clients]

    result = build(capture(talks, senders=[sender(OTHER, clients)]))

    assert result["forged_addresses"] == []
    assert len(result["hosts"]) == 201


def test_real_equipment_behind_the_same_mac_stays():
    other_mac = attempt(300, "10.0.0.31", OTHER)
    ipv6 = attempt(301, "fd00::7") | {"dst_ip": "fd00::20"}
    # Solo se le ve como destino, detrás de la MAC sospechosa.
    target = conversation(
        f"{VICTIM}:6000", "10.0.0.32:80", stream=302, dst_macs=[ATTACKER], dst_packets=0
    )

    result = flood(attempt(299, "10.0.0.30"), other_mac, ipv6, target, real=["10.0.0.30"])

    assert ips(result) == [VICTIM, "10.0.0.30", "10.0.0.31", "10.0.0.32", "fd00::7", "fd00::20"]
    assert len(result["links"]) == 4


def test_who_keeps_talking_stays_even_if_the_answers_are_not_seen():
    # Captura de un solo sentido: nadie parece dialogar, pero estos clientes son reales.
    clients = [attempt(500 + n, f"10.1.0.{n}", src_packets=2) for n in range(10)]

    assert len(ips(flood(*clients))) == 11


def test_forged_destinations_leave_the_inventory():
    # macof inventa también el destino.
    invented = [attempt(n, f"10.0.8.{n}") | {"dst_ip": f"10.0.9.{n}"} for n in range(200, 250)]

    result = flood(*invented)

    assert ips(result) == [VICTIM]
    assert result["meta"]["warnings"] == [
        "IP que parecen inventadas, fuera del inventario: 220",
    ]


def test_silent_target_stays():
    """Un destino que no responde se conserva si hay más de un motivo para creer que existe."""
    called_twice = [attempt(n, f"10.0.8.{n}") | {"dst_ip": "10.0.0.40"} for n in (200, 201)]
    called_by_real = attempt(202, "10.0.0.30", src_packets=3) | {"dst_ip": "10.0.0.41"}

    result = flood(*called_twice, called_by_real)

    assert ips(result) == [VICTIM, "10.0.0.30", "10.0.0.40", "10.0.0.41"]


def test_equipment_called_only_once_by_a_forged_address_stays():
    answers = attempt(203, "10.0.8.1", dst_packets=1) | {"dst_ip": "10.0.0.42"}
    talks_elsewhere = [
        attempt(204, "10.0.8.2") | {"dst_ip": "10.0.0.43"},
        attempt(205, "10.0.0.43", src_packets=3),
    ]
    declared = attempt(206, "10.0.8.3") | {"dst_ip": "10.0.0.44"}
    assets = Assets(details={"10.0.0.44": {"name": "PLC"}})

    result = flood(answers, *talks_elsewhere, declared, assets=assets)

    assert ips(result) == [VICTIM, "10.0.0.42", "10.0.0.43", "10.0.0.44"]


def test_declared_equipment_is_never_removed():
    assets = Assets(
        authorized_masters=["10.0.7.1"],
        engineering_stations=["10.0.7.2"],
        details={"10.0.7.3": {"name": "HMI"}},
    )

    assert ips(flood(assets=assets)) == [VICTIM, "10.0.7.1", "10.0.7.2", "10.0.7.3"]


def test_being_inside_a_zone_does_not_make_it_real(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text('[zonas]\nOT = ["10.0.0.0/8"]\n', encoding="utf-8")

    assert ips(flood(assets=load(path))) == [VICTIM]


def test_rules_ignore_conversations_between_forged_addresses():
    both = attempt(400, "10.0.7.200", dst_macs=[ATTACKER], dst_packets=1) | {"dst_ip": "10.0.7.201"}
    document = capture(
        [attempt(1, "10.0.7.1"), both], senders=[sender(ATTACKER, silent=120), sender(PLC)]
    )

    result = detect(document, build(document))

    assert {item["rule"] for item in result["findings"]} & {"mac_change", "shared_mac"} == set()
