from datetime import datetime, timedelta

import pytest

from icsagent.inventory.assets import Assets
from tests.fixtures.captures import conversation, modbus
from tests.test_detection import MASTER, OTHER, PLC, PLC_2, STATION, ask, coverage, detect, found

KNOWN = Assets(authorized_masters=[MASTER], engineering_stations=[STATION])
START = datetime.fromisoformat("2023-11-14T22:13:20+00:00")
ORDERS = [("device_restart", 1, "T0816"), ("listen_only", 4, "T0814")]


def at(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f000Z")


def diagnostic(src: str, subfunction: int, dst: str = PLC, **changes) -> dict:
    return ask(src, dst, function_code=8, subfunction=subfunction, **changes)


def answer(request: dict, exception: int | None) -> dict:
    return modbus(
        f"{request['dst_ip']}:502",
        f"{request['src_ip']}:50000",
        request=False,
        function_code=request["function_code"],
        frame=request["frame"] + 1,
        request_frame=request["frame"],
        exception_code=exception,
    )


@pytest.mark.parametrize(("rule", "subfunction", "technique"), ORDERS)
def test_dangerous_order(rule, subfunction, technique):
    result = detect(
        diagnostic(OTHER, subfunction, frame=8),
        diagnostic(OTHER, subfunction, frame=6),
        assets=KNOWN,
    )

    (finding,) = found(result, rule)
    assert (finding["severity"], finding["status"]) == ("high", "confirmed")
    assert finding["techniques"] == [technique]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC])
    assert finding["details"] == {"unit_id": 1, "rejected": 0, "gateway_timeouts": 0}
    assert (finding["count"], finding["evidence"]) == (2, [6, 8])


def test_other_diagnostics_are_not_dangerous():
    others = [diagnostic(OTHER, number) for number in (0, 2, 3, 10, 11, 20)]
    # En la función 43 el mismo número significa otra cosa.
    identification = ask(OTHER, function_code=43, subfunction=4)

    result = detect(*others, identification)

    assert [item["rule"] for item in result["findings"]] == ["masters_not_declared"]


def test_each_equipment_is_a_different_finding():
    result = detect(
        diagnostic(OTHER, 1),
        diagnostic(OTHER, 1, PLC_2),
        diagnostic(OTHER, 1, unit_id=2),
        diagnostic(MASTER, 1),
    )

    assert len(found(result, "device_restart")) == 4


def test_restarting_from_an_engineering_station_is_less_serious():
    def severity(rule, *records):
        (finding,) = found(detect(*records, assets=KNOWN), rule)
        return finding["severity"]

    assert severity("device_restart", diagnostic(STATION, 1)) == "medium"
    assert severity("device_restart", diagnostic(MASTER, 1)) == "high"
    assert severity("listen_only", diagnostic(STATION, 4)) == "high"


def test_rejected_order_goes_down_one_level():
    def judged(source, *exceptions):
        requests = [
            diagnostic(source, 1, frame=10 * number) for number in range(1, len(exceptions) + 1)
        ]
        answers = [answer(*pair) for pair in zip(requests, exceptions, strict=True)]
        (finding,) = found(detect(*requests, *answers, assets=KNOWN), "device_restart")
        return finding["severity"], finding["details"]["rejected"]

    assert judged(OTHER, 1) == ("medium", 1)
    assert judged(STATION, 1) == ("low", 1)
    # Basta con que una se acepte.
    assert judged(OTHER, 1, None) == ("high", 1)


@pytest.mark.parametrize(("code", "timeouts"), [(5, 0), (11, 1)])
def test_an_exception_that_does_not_reject_the_order(code, timeouts):
    request = diagnostic(OTHER, 4)

    (finding,) = found(detect(request, answer(request, code)), "listen_only")

    assert finding["severity"] == "high"
    assert finding["details"] == {"unit_id": 1, "rejected": 0, "gateway_timeouts": timeouts}


def write(seconds: float, **changes) -> dict:
    return ask(
        MASTER,
        **{"function_code": 6, "address": 10, "timestamp": at(seconds), "values": [1]} | changes,
    )


def test_repeated_writes_threshold():
    def repeated(number):
        records = [write(index * 0.04, frame=index + 1) for index in range(number)]
        return found(detect(*records, assets=KNOWN), "repeated_writes")

    assert repeated(199) == []
    (finding,) = repeated(200)
    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0806"]
    assert (finding["source_ip"], finding["target_ips"]) == (MASTER, [PLC])
    assert finding["details"] == {
        "unit_id": 1,
        "function_code": 6,
        "address": 10,
        "rejected": 0,
        "peak": 200,
        "threshold": 200,
        "window_seconds": 10,
    }
    assert finding["count"] == 200


def test_window_does_not_include_its_end():
    def repeated(last):
        return found(detect(*[write(0)] * 199, write(last)), "repeated_writes")

    assert repeated(9.9)
    assert not repeated(10)


@pytest.mark.parametrize("each_second", [1, 9])
def test_cyclic_control_is_not_brute_force(each_second):
    # Los ritmos medidos en dos instalaciones que funcionan con normalidad.
    records = [write(number / each_second) for number in range(300 * each_second)]

    assert found(detect(*records), "repeated_writes") == []


def test_the_evidence_is_the_busiest_moment():
    calm = [write(-100 * number, frame=number) for number in range(1, 6)]
    burst = [write(number * 0.04, frame=100 + number) for number in range(200)]

    (finding,) = found(detect(*reversed(burst), *calm), "repeated_writes")

    assert finding["count"] == 205
    assert finding["details"]["peak"] == 200
    assert finding["evidence"] == list(range(100, 110))


@pytest.mark.parametrize(
    "change",
    [{"address": 11}, {"unit_id": 2}, {"function_code": 5}, {"src_ip": OTHER}, {"dst_ip": PLC_2}],
)
def test_writes_to_different_points_are_not_added_up(change):
    records = [write(number * 0.02, **(change if number % 2 else {})) for number in range(398)]

    assert found(detect(*records), "repeated_writes") == []


def test_repeated_writes_that_the_equipment_rejects():
    records = [write(number * 0.04, frame=2 * number + 1) for number in range(200)]
    answers = [answer(record, 2) for record in records]

    (finding,) = found(detect(*records, *answers), "repeated_writes")

    assert (finding["severity"], finding["details"]["rejected"]) == ("low", 200)


def test_request_flood_threshold():
    def flood(number, **changes):
        records = [
            ask(MASTER if index % 2 else OTHER, timestamp=at(index * 0.004), **changes)
            for index in range(number)
        ]
        return found(detect(*records), "request_flood")

    assert flood(199) == []
    (finding,) = flood(200)
    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0814"]
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC])
    assert finding["details"] == {
        "sources": [MASTER, OTHER],
        "requests_by_source": {MASTER: 100, OTHER: 100},
        "peak": 200,
        "threshold": 200,
        "window_seconds": 1,
    }
    assert finding["count"] == 200


def test_flood_with_a_single_origin_names_it():
    records = [ask(OTHER, timestamp=at(number * 0.004)) for number in range(200)]

    (finding,) = found(detect(*records), "request_flood")

    assert finding["source_ip"] == OTHER


def test_flood_tells_who_sends_the_most():
    records = [
        ask(MASTER if number % 50 == 0 else OTHER, timestamp=at(number * 0.004))
        for number in range(200)
    ]

    (finding,) = found(detect(*records), "request_flood")

    assert finding["details"]["sources"] == [MASTER, OTHER]
    assert list(finding["details"]["requests_by_source"].items()) == [(OTHER, 196), (MASTER, 4)]


def test_requests_to_several_equipments_are_not_a_flood():
    records = [
        ask(OTHER, PLC if number % 2 else PLC_2, timestamp=at(number * 0.002))
        for number in range(398)
    ]

    assert found(detect(*records), "request_flood") == []


def test_messages_without_time_are_left_out_of_the_windows():
    records = [write(number * 0.04) for number in range(199)] + [write(0, timestamp=None)] * 5

    result = detect(*records)

    assert found(result, "repeated_writes") == []
    assert coverage(result, "repeated_writes")[0] == "checked"


def connect(number: int, step: float = 0.1, **changes) -> dict:
    """Intento de conexión sin respuesta, cada uno desde una dirección distinta."""
    options = {
        "first_time": at(number * step),
        "first_frame": number + 1,
        "dst_payload_bytes": 0,
        "stream": number,
    }
    return conversation(f"172.16.0.{number}:1024", f"{PLC}:502", **options | changes)


def syn_floods(*conversations) -> list[dict]:
    return found(detect(conversations=list(conversations)), "syn_flood")


def test_syn_flood_threshold():
    assert syn_floods(*(connect(number) for number in range(99))) == []

    (finding,) = syn_floods(*(connect(number) for number in range(100)))

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0814"]
    assert (finding["source_ip"], finding["target_ips"]) == (None, [PLC])
    assert finding["details"] == {
        "port": 502,
        "source_count": 100,
        "peak": 100,
        "threshold": 100,
        "window_seconds": 10,
    }
    assert (finding["count"], finding["evidence"]) == (100, list(range(1, 11)))


def test_syn_flood_with_a_single_origin_names_it():
    (finding,) = syn_floods(
        *(connect(number, src_ip=OTHER) for number in range(100)), connect(200, step=1)
    )

    assert (finding["source_ip"], finding["details"]["source_count"]) == (OTHER, 1)
    assert finding["count"] == 101


@pytest.mark.parametrize(
    "changes",
    [{"dst_payload_bytes": 9}, {"syn_seen": False}, {"transport": "udp"}, {"step": 0.2}],
    ids=["respondidas", "sin_syn", "udp", "despacio"],
)
def test_other_connections_are_not_a_syn_flood(changes):
    assert syn_floods(*(connect(number, **changes) for number in range(150))) == []


def test_attempts_to_several_ports_are_not_a_syn_flood():
    assert syn_floods(*(connect(number, dst_port=number % 2) for number in range(100))) == []
