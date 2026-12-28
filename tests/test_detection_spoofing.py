import pytest

from tests.fixtures.captures import conversation, modbus, sender
from tests.test_detection import MASTER, OTHER, PLC, ask, coverage, detect, found

REMOTE, REMOTE_2 = "192.168.1.5", "192.168.1.6"
MAC, MAC_2, MAC_3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"


def talk(src: str, src_macs, dst: str, dst_macs, frame: int = 1, **changes) -> dict:
    options = {"src_macs": list(src_macs), "dst_macs": list(dst_macs), "first_frame": frame}
    return conversation(f"{src}:50000", f"{dst}:502", **options | changes)


def judged(rule: str, *conversations) -> list[dict]:
    return found(detect(conversations=list(conversations)), rule)


def test_address_that_changes_its_mac():
    (finding,) = judged(
        "mac_change",
        talk(MASTER, [MAC], PLC, [MAC_2], frame=4),
        talk(MASTER, [MAC], PLC, [MAC_2], frame=6),
        talk(MASTER, [MAC], PLC, [MAC_3], frame=9),
    )

    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == ["T0830"]
    assert (finding["source_ip"], finding["target_ips"]) == (PLC, [])
    assert finding["details"] == {"macs": [MAC_2, MAC_3]}
    assert (finding["count"], finding["evidence"]) == (2, [4, 9])


def test_mac_that_changes_within_one_conversation():
    (finding,) = judged("mac_change", talk(MASTER, [MAC, MAC_3], PLC, [MAC_2], frame=4))

    assert (finding["source_ip"], finding["evidence"]) == (MASTER, [4])


def test_macs_of_routers_are_not_changes():
    # Dos routers, y un equipo que además se ve al otro lado de uno de ellos.
    conversations = [
        talk(MASTER, [MAC], PLC, [MAC_2]),
        talk(REMOTE, [MAC], PLC, [MAC_2]),
        talk(REMOTE, [MAC_3], PLC, [MAC_3]),
    ]

    assert judged("mac_change", *conversations) == []


def test_stable_macs_and_broadcast_are_not_changes():
    assert (
        judged(
            "mac_change",
            talk(MASTER, [MAC], PLC, [MAC_2]),
            talk(MASTER, [MAC], "10.0.0.255", ["ff:ff:ff:ff:ff:ff"]),
            talk(MASTER, [MAC], "224.0.0.5", [MAC_2, MAC_3]),
            # Encendido a distancia: va a la IP del equipo, pero a todas las MAC.
            talk(MASTER, [MAC], PLC, ["ff:ff:ff:ff:ff:ff"], transport="udp"),
        )
        == []
    )


def test_two_addresses_with_the_same_mac():
    (finding,) = judged(
        "shared_mac",
        talk(OTHER, [MAC], PLC, [MAC_2], frame=8),
        talk(MASTER, [MAC], PLC, [MAC_2], frame=5),
        talk(MASTER, [MAC], PLC, [MAC_2], frame=3),
    )

    assert (finding["severity"], finding["status"]) == ("low", "unconfirmed")
    assert finding["techniques"] == ["T0830"]
    assert (finding["source_ip"], finding["target_ips"]) == (None, [MASTER, OTHER])
    assert finding["details"] == {"mac": MAC, "subnet": "10.0.0.0/24"}
    assert (finding["count"], finding["evidence"]) == (2, [3, 8])


def test_equipment_behind_a_router_shares_its_mac():
    assert (
        judged(
            "shared_mac",
            talk(REMOTE, [MAC], PLC, [MAC_2]),
            talk(REMOTE_2, [MAC], PLC, [MAC_2]),
        )
        == []
    )


def test_several_ipv6_addresses_in_one_equipment_are_normal():
    assert (
        judged(
            "shared_mac",
            conversation("fd00::1:50000", "fd00::9:502", src_macs=[MAC], dst_macs=[MAC_2]),
            conversation("fd00::2:50000", "fd00::9:502", src_macs=[MAC], dst_macs=[MAC_2]),
        )
        == []
    )


def reply(frame: int, request_frame: int | None, **changes) -> dict:
    return modbus(
        f"{PLC}:502",
        f"{MASTER}:50000",
        request=False,
        frame=frame,
        request_frame=request_frame,
        **changes,
    )


LINE = conversation(f"{MASTER}:50000", f"{PLC}:502", protocols=["mbtcp"], undissected=False)


def test_answer_that_nobody_asked_for():
    normal = [ask(MASTER, frame=4), reply(5, 4), ask(MASTER, frame=11), reply(12, 11)]
    result = detect(*normal, reply(9, None), reply(7, None))

    (finding,) = found(result, "unsolicited_response")
    assert (finding["severity"], finding["status"]) == ("low", "unconfirmed")
    assert finding["techniques"] == []
    assert (finding["source_ip"], finding["target_ips"]) == (PLC, [MASTER])
    assert (finding["count"], finding["evidence"]) == (2, [7, 9])


def test_answers_to_questions_asked_before_the_capture_started():
    result = detect(reply(2, None), ask(MASTER, frame=3), reply(4, None), reply(5, 3))

    assert found(result, "unsolicited_response") == []


def test_each_connection_has_its_own_start():
    result = detect(
        ask(MASTER, frame=4), reply(5, 4), reply(9, None, tcp_stream=1), conversations=[LINE]
    )

    assert found(result, "unsolicited_response") == []


def test_missing_traffic_explains_an_answer_without_question():
    broken = LINE | {"undissected": True}
    # Un stream UDP puede tener el mismo número y no dice nada de este.
    other = conversation(f"{MASTER}:1", f"{PLC}:2", transport="udp", undissected=True)

    def answers(*conversations):
        records = [ask(MASTER, frame=4), reply(5, 4), reply(9, None)]
        result = detect(*records, conversations=list(conversations))
        return found(result, "unsolicited_response")

    assert answers(broken) == []
    assert len(answers(LINE, other)) == 1


def sequence(*identifiers: int, **changes) -> list[dict]:
    return [
        ask(MASTER, transaction_id=number % 65536, frame=frame, **changes)
        for frame, number in enumerate(identifiers, 1)
    ]


def jumps(*records, **options) -> list[dict]:
    return found(detect(*records, **options), "transaction_id_jump")


def test_jump_in_the_sequence():
    # Una orden intercalada: la cuenta salta y vuelve atrás.
    (finding,) = jumps(*sequence(*range(100, 120), 9000, *range(120, 140)))

    assert (finding["severity"], finding["status"]) == ("low", "unconfirmed")
    assert finding["techniques"] == []
    assert (finding["source_ip"], finding["target_ips"]) == (MASTER, [PLC])
    assert finding["details"] == {
        "tcp_stream": 0,
        "jumps": [{"from": 9000, "to": 120}],
    }
    assert (finding["count"], finding["evidence"]) == (1, [21, 22])


def test_inserted_number_lower_than_the_sequence():
    (finding,) = jumps(*sequence(*range(100, 120), 5, *range(120, 140)))

    assert finding["details"]["jumps"] == [{"from": 119, "to": 5}]


def test_counter_shared_by_several_connections_only_goes_forward():
    numbers, last = [], 0
    for index in range(400):
        last += 3 if index % 15 == 0 else 1
        numbers.append(last)

    assert jumps(*sequence(*numbers)) == []


def test_repeated_request_is_not_a_jump():
    assert jumps(*sequence(*range(30), 29, *range(30, 60))) == []


def test_sequence_that_restarts_after_the_last_number():
    assert jumps(*sequence(*range(65520, 65560))) == []


def test_minimum_number_of_requests():
    assert jumps(*sequence(*range(100, 118), 5)) == []
    assert len(jumps(*sequence(*range(100, 119), 5))) == 1


def test_minimum_regularity():
    # 21 peticiones, 20 pasos: con 2 saltos se cumple el 90 %; con 3, no.
    assert len(jumps(*sequence(*range(100, 119), 500, 5))) == 1
    assert jumps(*sequence(*range(100, 118), 500, 900, 5)) == []


@pytest.mark.parametrize("identifiers", [[0] * 40, [*range(0, 80, 2), 1], [7, 3000, 12, 9] * 10])
def test_masters_that_do_not_count_one_by_one(identifiers):
    assert jumps(*sequence(*identifiers)) == []


def test_each_connection_has_its_own_sequence():
    records = [
        record
        for pair in zip(sequence(*range(30)), sequence(*range(500, 530), tcp_stream=1), strict=True)
        for record in pair
    ]

    assert jumps(*records) == []


def test_missing_traffic_explains_a_jump():
    records = sequence(*range(30, 50), *range(20))

    assert len(jumps(*records, conversations=[LINE])) == 1
    assert jumps(*records, conversations=[LINE | {"undissected": True}]) == []


def test_many_forged_addresses_behind_one_mac():
    senders = [sender(MAC, [PLC, MASTER], silent=120), sender(MAC_2, [OTHER], silent=1)]

    (finding,) = found(detect(senders=senders), "forged_addresses")

    assert (finding["severity"], finding["status"]) == ("medium", "unconfirmed")
    assert finding["techniques"] == []
    # La MAC puede estar copiada: no se acusa a quien la usa.
    assert (finding["source_ip"], finding["target_ips"]) == (None, [])
    assert finding["details"] == {
        "mac": MAC,
        "ips": [MASTER, PLC],
        "peak": 120,
        "threshold": 100,
        "window_seconds": 10,
    }
    assert (finding["count"], finding["evidence"]) == (120, list(range(1, 11)))


def test_router_with_many_real_addresses_is_not_forging():
    clients = [f"10.1.{n // 250}.{n % 250 + 1}" for n in range(500)]

    assert found(detect(senders=[sender(MAC, clients)]), "forged_addresses") == []


def test_forged_addresses_are_checked_even_if_no_equipment_is_left():
    result = detect(conversations=[], senders=[sender(MAC, silent=120)])

    assert len(found(result, "forged_addresses")) == 1
    assert coverage(result, "forged_addresses") == ("checked", None)

    reason = "no hay paquetes IPv4 con dirección MAC"
    assert coverage(detect(), "forged_addresses") == ("not_checked", reason)


def test_capture_without_mac_addresses():
    result = detect(conversations=[talk(MASTER, [], PLC, [])])

    for rule in ("mac_change", "shared_mac"):
        assert coverage(result, rule) == ("not_checked", "la captura no guarda direcciones MAC")
