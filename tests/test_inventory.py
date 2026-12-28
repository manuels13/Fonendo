import json

import pytest

from icsagent.cli import main
from icsagent.inventory import build
from tests.fixtures.captures import capture, conversation, modbus

MASTER, PLC = "10.0.0.9:49152", "10.0.0.20:502"


def hosts(*args, **kwargs) -> dict[str, dict]:
    return {host["ip"]: host for host in build(capture(*args, **kwargs))["hosts"]}


def roles(host: dict) -> list[tuple]:
    return [(role["role"], role["protocol"], role["port"]) for role in host["roles"]]


def test_modbus_master_and_slave():
    found = hosts(
        [conversation(MASTER, PLC, protocols=["modbus"])],
        [
            modbus(MASTER, PLC, request=True, frame=4),
            modbus(PLC, MASTER, request=False, frame=5, unit_id=3),
        ],
    )

    assert found["10.0.0.9"]["roles"] == [
        {
            "role": "master",
            "protocol": "modbus",
            "port": 502,
            "frame": 4,
            "recognized_by": "protocol",
        }
    ]
    assert found["10.0.0.20"]["roles"] == [
        {
            "role": "slave",
            "protocol": "modbus",
            "port": 502,
            "frame": 5,
            "recognized_by": "protocol",
        }
    ]
    assert found["10.0.0.20"]["unit_ids"] == [3]
    assert found["10.0.0.9"]["unit_ids"] == []


def test_host_that_is_master_and_slave():
    gateway = "10.0.0.20:50000"
    found = hosts(
        [
            conversation(MASTER, PLC, protocols=["modbus"]),
            conversation(gateway, "10.0.0.30:502", stream=1, protocols=["modbus"]),
        ],
        [
            modbus(PLC, MASTER, request=False),
            modbus(gateway, "10.0.0.30:502", request=True, tcp_stream=1),
        ],
    )

    assert sorted(role["role"] for role in found["10.0.0.20"]["roles"]) == ["master", "slave"]


def test_unanswered_connection_gives_no_role():
    scan = conversation(
        "10.0.0.66:40000",
        PLC,
        src_payload_bytes=0,
        dst_payload_bytes=0,
        syn_ack_seen=False,
    )

    found = hosts([scan])

    assert found["10.0.0.66"]["roles"] == []
    assert found["10.0.0.20"]["roles"] == []


@pytest.mark.parametrize("server_first", [True, False])
def test_conversation_without_syn_is_oriented_by_known_port(server_first):
    ends = ["10.0.0.30:102", "10.0.0.9:50000"]
    if not server_first:
        ends.reverse()
    partial = conversation(
        *ends, protocols=["tpkt", "cotp", "s7comm"], syn_seen=False, syn_ack_seen=False
    )

    found = hosts([partial])

    assert roles(found["10.0.0.30"]) == [("server", "s7comm", 102)]
    assert roles(found["10.0.0.9"]) == [("client", "s7comm", 102)]


def test_conversation_without_syn_or_known_port_gives_no_role():
    unknown = conversation("10.0.0.1:50001", "10.0.0.2:50002", syn_seen=False, syn_ack_seen=False)

    assert all(not host["roles"] for host in hosts([unknown]).values())


def test_repeated_connections_give_one_role():
    again = [conversation(f"10.0.0.9:{port}", "10.0.0.30:445") for port in (50000, 50001)]

    assert roles(hosts(again)["10.0.0.30"]) == [("server", "smb", 445)]


def test_macs_and_the_addresses_that_share_them():
    router = "02:00:00:00:00:01"
    result = build(
        capture(
            [
                conversation("192.168.1.10:50000", PLC, src_macs=[router], dst_macs=["02:aa"]),
                conversation("192.168.1.6:50000", PLC, src_macs=[router], dst_macs=["02:bb"]),
            ]
        )
    )

    assert {host["ip"]: host["macs"] for host in result["hosts"]} == {
        "10.0.0.20": ["02:aa", "02:bb"],
        "192.168.1.6": [router],
        "192.168.1.10": [router],
    }
    assert result["shared_macs"] == [{"mac": router, "ips": ["192.168.1.6", "192.168.1.10"]}]


@pytest.mark.parametrize("other", ["fd00::1", "fe80::1", "169.254.3.4"])
def test_normal_addresses_of_one_machine_do_not_count_as_sharing(other):
    mac = "02:00:00:00:00:01"
    pairs = [
        conversation(MASTER, PLC, src_macs=[mac]),
        conversation(f"{other}:50000", PLC, src_macs=[mac]),
    ]

    assert build(capture(pairs))["shared_macs"] == []


def test_inventory_grows_in_proportion_to_the_hosts_behind_a_router():
    pairs = [
        conversation(MASTER, f"20.0.{n // 250}.{n % 250 + 1}:443", stream=n, dst_macs=["02:aa"])
        for n in range(1000)
    ]

    assert len(json.dumps(build(capture(pairs)))) < 3_000_000


def test_address_that_never_sent_anything_is_marked():
    silent = conversation(MASTER, PLC, dst_packets=0, dst_payload_bytes=0, syn_ack_seen=False)
    closed = conversation(MASTER, "10.0.0.21:502", dst_packets=1, dst_payload_bytes=0)

    found = hosts([silent, closed])

    assert {ip: host["seen_sending"] for ip, host in found.items()} == {
        "10.0.0.9": True,
        "10.0.0.20": False,
        "10.0.0.21": True,
    }


def test_cli_counts_silent_addresses_apart(tmp_path, capsys):
    source = tmp_path / "c.json"
    scan = [
        conversation(MASTER, f"10.0.0.{n}:502", stream=n, dst_packets=0, dst_payload_bytes=0)
        for n in range(20, 50)
    ]
    source.write_text(json.dumps(capture(scan)), encoding="utf-8")

    main(["inventory", str(source)])

    assert capsys.readouterr().err.splitlines() == [
        "Correcto: 1 equipo (0 maestros Modbus, 0 esclavos Modbus), 0 observaciones, "
        "30 direcciones que no respondieron"
    ]


def test_client_role_needs_data_from_the_client():
    greeting = conversation(MASTER, "10.0.0.30:21", protocols=["ftp"], src_payload_bytes=0)

    found = hosts([greeting])

    assert roles(found["10.0.0.9"]) == []
    assert roles(found["10.0.0.30"]) == [("server", "ftp", 21)]


def test_role_keeps_the_earliest_frame():
    later = conversation("10.0.0.9:50001", "10.0.0.30:22", protocols=["ssh"], first_frame=8)
    earlier = conversation("10.0.0.9:50002", "10.0.0.30:22", protocols=["ssh"], first_frame=3)

    assert hosts([later, earlier])["10.0.0.30"]["roles"][0]["frame"] == 3


def test_multicast_and_broadcast_are_not_hosts():
    found = hosts(
        [
            conversation("10.0.0.9:5355", "224.0.0.252:5355", transport="udp"),
            conversation("10.0.0.9:5355", "ff02::1:3:5355", transport="udp"),
            conversation(
                "10.0.0.9:137", "10.0.0.255:137", transport="udp", dst_macs=["ff:ff:ff:ff:ff:ff"]
            ),
        ]
    )

    assert list(found) == ["10.0.0.9"]


def test_identity_is_merged_from_every_answer_of_one_unit():
    found = hosts(
        [conversation(MASTER, PLC)],
        [
            modbus(PLC, MASTER, request=False, identity={"vendor_name": "Schneider"}),
            modbus(PLC, MASTER, request=False, identity={"revision": "v2.5"}),
        ],
    )

    assert found["10.0.0.20"]["identities"] == [
        {"unit_id": 1, "declared": {"vendor_name": "Schneider", "revision": "v2.5"}}
    ]
    assert found["10.0.0.9"]["identities"] == []


def test_devices_behind_a_gateway_keep_their_own_identity():
    first = {"vendor_name": "ACME", "product_code": "A1", "revision": "1.0"}
    second = {"vendor_name": "OTRO", "revision": "9.9"}
    found = hosts(
        [conversation(MASTER, PLC)],
        [
            modbus(PLC, MASTER, request=False, unit_id=2, identity=second),
            modbus(PLC, MASTER, request=False, unit_id=1, identity=first),
        ],
    )

    assert found["10.0.0.20"]["identities"] == [
        {"unit_id": 1, "declared": first},
        {"unit_id": 2, "declared": second},
    ]


def test_subnets_are_assumed_and_say_so():
    result = build(capture([conversation("10.0.0.9:1", "10.0.1.20:502")], warnings=["aviso"]))

    assert [host["subnet"] for host in result["hosts"]] == ["10.0.0.0/24", "10.0.1.0/24"]
    assert result["meta"]["assumed_subnets"] is True
    assert result["meta"]["warnings"] == ["aviso"]
    assert result["meta"]["capture_sha256"] == "0" * 64


def test_hosts_are_sorted_by_address():
    pairs = [conversation("10.0.0.100:1", "10.0.0.20:502"), conversation("10.0.0.3:1", PLC)]

    assert list(hosts(pairs)) == ["10.0.0.3", "10.0.0.20", "10.0.0.100"]


def test_cli_writes_the_inventory(tmp_path):
    source, out = tmp_path / "c.json", tmp_path / "i.json"
    source.write_text(json.dumps(capture([conversation(MASTER, PLC)])), encoding="utf-8")

    assert main(["inventory", str(source), "--out", str(out)]) == 0

    assert len(json.loads(out.read_text(encoding="utf-8"))["hosts"]) == 2


@pytest.mark.parametrize(
    "content",
    ["no es json", "[]", '{"meta": {"schema_version": 1}}', '{"meta": {"schema_version": 5}}'],
)
def test_invalid_input_gives_a_clear_message(tmp_path, capsys, content):
    source = tmp_path / "c.json"
    source.write_text(content, encoding="utf-8")

    assert main(["inventory", str(source)]) != 0

    assert capsys.readouterr().err.startswith("error:")


def test_output_cannot_overwrite_the_input(tmp_path, capsys):
    source = tmp_path / "c.json"
    source.write_text(json.dumps(capture()), encoding="utf-8")
    before = source.read_bytes()

    assert main(["inventory", str(source), "--out", str(source)]) != 0

    assert source.read_bytes() == before


def test_cli_reports_the_result(tmp_path, capsys):
    source, out = tmp_path / "c.json", tmp_path / "i.json"
    document = capture(
        [conversation(MASTER, PLC)],
        [modbus(MASTER, PLC, request=True), modbus(PLC, MASTER, request=False)],
        warnings=["paquetes mal formados: 2"],
    )
    source.write_text(json.dumps(document), encoding="utf-8")

    main(["inventory", str(source), "--out", str(out)])

    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.splitlines() == [
        "Correcto, con avisos: 2 equipos (1 maestro Modbus, 1 esclavo Modbus), 0 observaciones",
        "  aviso: paquetes mal formados: 2",
        f"Guardado en {out}",
    ]


def test_cli_result_does_not_mix_with_the_json(tmp_path, capsys):
    source = tmp_path / "c.json"
    source.write_text(json.dumps(capture([conversation(MASTER, PLC)])), encoding="utf-8")

    main(["inventory", str(source)])

    shown = capsys.readouterr()
    assert json.loads(shown.out)["meta"]["schema_version"] == 1
    assert shown.err.splitlines() == [
        "Correcto: 2 equipos (0 maestros Modbus, 0 esclavos Modbus), 0 observaciones"
    ]


def declared(ip: str | None, **changes) -> dict:
    record = {
        "ip": ip,
        "mac": None,
        "source": "ntlm",
        "declared": "5.1.2600",
        "product": "Windows XP",
        "frame": 7,
    }
    record.update(changes)
    return record


def test_declared_systems_go_to_their_host():
    smb = declared("10.0.0.9", source="smb", declared="Windows 2002 2600", product=None)
    result = build(capture([conversation(MASTER, PLC)], systems=[declared("10.0.0.9"), smb]))

    systems = {host["ip"]: host["systems"] for host in result["hosts"]}
    assert systems["10.0.0.9"] == [
        {"source": "ntlm", "declared": "5.1.2600", "product": "Windows XP", "frame": 7},
        {"source": "smb", "declared": "Windows 2002 2600", "product": None, "frame": 7},
    ]
    assert systems["10.0.0.20"] == []
    assert result["other_systems"] == []


@pytest.mark.parametrize("ip", [None, "10.0.0.250"])
def test_system_without_a_seen_host_is_listed_apart(ip):
    switch = declared(ip, mac="02:00:00:00:00:07", source="lldp", declared="SCALANCE")

    result = build(capture([conversation(MASTER, PLC)], systems=[switch]))

    assert result["other_systems"] == [switch]
    assert ip not in [host["ip"] for host in result["hosts"]]
