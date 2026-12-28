from icsagent.inventory.assets import Assets
from tests.fixtures.captures import modbus
from tests.test_detection import MASTER, OTHER, PLC, PLC_2, STATION, ask, coverage, detect, found

KNOWN = Assets(authorized_masters=[MASTER], engineering_stations=[STATION])


def write(src: str, dst: str = PLC, **changes) -> dict:
    order = {"function_code": 6, "function_name": "Write Single Register", "address": 10}
    return ask(src, dst, **{**order, "values": [1], **changes})


def rejection(request: dict, **changes) -> dict:
    answer = modbus(
        f"{request['dst_ip']}:502",
        f"{request['src_ip']}:50000",
        request=False,
        function_code=request["function_code"],
        transaction_id=request["transaction_id"],
        frame=request["frame"] + 1,
        request_frame=request["frame"],
        exception_code=2,
    )
    return answer | changes


def test_repeated_orders_are_one_row():
    result = detect(
        write(MASTER, frame=9, values=[2]),
        write(MASTER, frame=4, values=[1]),
        write(MASTER, frame=6, values=[1]),
        assets=KNOWN,
    )

    assert result["writes"] == [
        {
            "source_ip": MASTER,
            "target_ip": PLC,
            "unit_id": 1,
            "function_code": 6,
            "function_name": "Write Single Register",
            "address": 10,
            "authorized": True,
            "count": 3,
            "rejected": 0,
            "distinct_values": 2,
            "first_frame": 4,
            "last_frame": 9,
        }
    ]


def test_every_write_request_is_counted_and_nothing_else():
    writes = [write(MASTER, function_code=code) for code in (5, 6, 15, 16, 21, 22, 23)]
    others = [ask(MASTER, function_code=code) for code in (1, 2, 3, 4, 7, 8, 17, 20, 24, 43)]
    answer = modbus(f"{PLC}:502", f"{MASTER}:50000", request=False, function_code=6)

    rows = detect(*writes, *others, answer)["writes"]

    assert [row["function_code"] for row in rows] == [5, 6, 15, 16, 21, 22, 23]
    assert sum(row["count"] for row in rows) == 7


def test_different_orders_are_different_rows():
    base = write(MASTER)
    changes = [
        {},
        {"src_ip": OTHER},
        {"dst_ip": PLC_2},
        {"unit_id": 2},
        {"function_code": 16},
        {"address": 11},
    ]

    rows = detect(*[base | change for change in changes])["writes"]

    assert [row["count"] for row in rows] == [1] * 6
    assert [row["source_ip"] for row in rows] == [MASTER] * 5 + [OTHER]


def test_rejected_orders_are_matched_one_to_one():
    first = write(MASTER, frame=4, transaction_id=1)
    second = write(MASTER, frame=4, transaction_id=2, address=11)
    accepted = rejection(second, exception_code=None)

    rows = detect(first, second, rejection(first), accepted)["writes"]

    assert [(row["address"], row["rejected"]) for row in rows] == [(10, 1), (11, 0)]


def test_unknown_address_and_values():
    rows = detect(
        write(MASTER, function_code=21, address=None, values=None),
        write(MASTER, function_code=21, address=0, values=None),
    )["writes"]

    assert [(row["address"], row["distinct_values"]) for row in rows] == [(None, None), (0, None)]


def test_authorization_of_each_write():
    orders = [write(MASTER), write(STATION), write(OTHER)]

    def authorized(assets):
        rows = detect(*orders, assets=assets)["writes"]
        return {row["source_ip"]: row["authorized"] for row in rows}

    assert authorized(KNOWN) == {MASTER: True, STATION: True, OTHER: False}
    assert authorized(None) == {MASTER: None, STATION: None, OTHER: None}


def test_unauthorized_write():
    rejected = write(OTHER, PLC_2, frame=8)
    result = detect(
        write(MASTER, frame=4),
        write(OTHER, frame=7),
        rejected,
        rejection(rejected),
        ask(OTHER, frame=20),
        assets=KNOWN,
    )

    (finding,) = found(result, "unauthorized_write")
    assert (finding["severity"], finding["status"]) == ("high", "confirmed")
    assert finding["techniques"] == ["T1692.001", "T0836"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC, PLC_2])
    assert finding["details"] == {"functions": [6], "rejected": 1}
    assert (finding["count"], finding["evidence"]) == (2, [7, 8])


def test_writing_coils_does_not_modify_a_parameter():
    result = detect(write(OTHER, function_code=5), write(OTHER, function_code=15), assets=KNOWN)

    (finding,) = found(result, "unauthorized_write")
    assert finding["techniques"] == ["T1692.001"]
    assert finding["details"]["functions"] == [5, 15]


def test_reading_is_not_an_unauthorized_write():
    assert found(detect(ask(OTHER), assets=KNOWN), "unauthorized_write") == []


def test_writes_are_not_judged_without_a_list_of_masters():
    result = detect(write(OTHER))

    assert found(result, "unauthorized_write") == []
    assert coverage(result, "unauthorized_write")[0] == "not_checked"


def test_two_writers_on_the_same_unit():
    result = detect(write(MASTER, frame=4), *[write(OTHER, frame=n) for n in (8, 6, 7)])

    (finding,) = found(result, "multiple_writers")
    # Sin lista de maestros puede ser uno de respaldo.
    assert (finding["severity"], finding["status"]) == ("low", "unconfirmed")
    assert finding["techniques"] == []
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC])
    assert finding["details"] == {"writers": [MASTER, OTHER], "unit_ids": [1]}
    # La primera escritura de cada uno, para que no falte ninguno.
    assert (finding["count"], finding["evidence"]) == (1, [4, 6])


def test_a_backup_master_is_one_finding_for_all_its_equipment():
    targets = [(PLC_2, 1), (PLC, 1), (PLC, 3)]
    orders = [
        write(source, target, unit_id=unit_id, frame=frame - index)
        for source, frame in ((MASTER, 50), (OTHER, 7))
        for index, (target, unit_id) in enumerate(targets)
    ]
    alone = write(STATION, "10.0.0.30", frame=2)

    (finding,) = found(detect(*orders, alone), "multiple_writers")

    assert finding["target_ips"] == [PLC, PLC_2]
    assert finding["details"] == {"writers": [MASTER, OTHER], "unit_ids": [1, 3]}
    assert (finding["count"], finding["evidence"]) == (3, [5, 48])


def test_each_group_of_writers_is_a_different_finding():
    orders = [write(MASTER), write(OTHER), write(MASTER, PLC_2), write(STATION, PLC_2)]

    findings = found(detect(*orders), "multiple_writers")

    assert [item["details"]["writers"] for item in findings] == [[MASTER, OTHER], [MASTER, STATION]]


def test_several_writers_are_less_serious_when_all_are_authorized():
    def judged(*sources):
        (finding,) = found(
            detect(*[write(source) for source in sources], assets=KNOWN), "multiple_writers"
        )
        return finding["severity"], finding["status"]

    assert judged(MASTER, STATION) == ("low", "confirmed")
    assert judged(MASTER, OTHER) == ("medium", "confirmed")


def test_writers_of_different_equipment_do_not_coincide():
    result = detect(
        write(MASTER),
        write(OTHER, PLC_2),
        # Otro equipo tras la misma pasarela.
        write(OTHER, unit_id=2),
        # Leer no es escribir.
        ask(STATION),
    )

    assert found(result, "multiple_writers") == []
