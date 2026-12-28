from ipaddress import ip_network

import pytest

from icsagent.inventory.assets import Assets
from tests.fixtures.captures import arp, conversation, icmp
from tests.test_detection import MASTER, OTHER, PLC, PLC_2, STATION, ask, coverage, detect, found
from tests.test_detection_orders import answer, at

KNOWN = Assets(authorized_masters=[MASTER], engineering_stations=[STATION])


def test_asking_what_an_equipment_is():
    result = detect(
        ask(OTHER, function_code=43, subfunction=14, frame=9),
        ask(OTHER, PLC_2, function_code=17, frame=5),
        assets=KNOWN,
    )

    (finding,) = found(result, "device_identification")
    assert (finding["severity"], finding["status"]) == ("low", "confirmed")
    assert finding["techniques"] == ["T0888"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC, PLC_2])
    assert finding["details"] == {"functions": [17, 43]}
    assert (finding["count"], finding["evidence"]) == (2, [5, 9])


def test_engineering_station_may_ask_what_an_equipment_is():
    def sources(assets):
        records = [ask(source, function_code=17) for source in (MASTER, STATION)]
        findings = found(detect(*records, assets=assets), "device_identification")
        return [finding["source_ip"] for finding in findings]

    assert sources(KNOWN) == [MASTER]
    assert sources(None) == [MASTER, STATION]


@pytest.mark.parametrize("order", [(43, 13), (3, None), (8, 14)])
def test_other_functions_do_not_identify(order):
    function, subfunction = order
    record = ask(OTHER, function_code=function, subfunction=subfunction)

    assert found(detect(record), "device_identification") == []


def read(address: int, seconds: float = 0, **changes) -> dict:
    order = {"function_code": 3, "address": address, "quantity": 1, "frame": 10 * address + 1}
    return ask(OTHER, **order | {"timestamp": at(seconds)} | changes)


def test_address_sweep_threshold():
    def sweep(number):
        return found(detect(*[read(n, n) for n in range(number)]), "address_sweep")

    assert sweep(49) == []
    (finding,) = sweep(50)
    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0861"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC])
    assert finding["details"] == {
        "unit_id": 1,
        "illegal_addresses": 0,
        "illegal_addresses_threshold": 5,
        "peak": 50,
        "threshold": 50,
        "window_seconds": 60,
    }
    assert finding["count"] == 50


def test_slow_reading_is_not_a_sweep():
    assert found(detect(*[read(n, n * 2) for n in range(100)]), "address_sweep") == []


def test_polling_many_addresses_is_not_a_sweep():
    # Un maestro normal lee siempre lo mismo: cada rango se repite.
    records = [read(n, turn * 5) for turn in range(2) for n in range(80)]

    assert found(detect(*records), "address_sweep") == []


def test_the_same_address_with_another_size_or_function_is_another_range():
    records = [
        read(n, quantity=q, function_code=f) for n in range(13) for q in (1, 2) for f in (3, 4)
    ]

    (finding,) = found(detect(*records), "address_sweep")

    assert finding["details"]["peak"] == 52


@pytest.mark.parametrize("change", [{"dst_ip": PLC_2}, {"unit_id": 2}, {"src_ip": MASTER}])
def test_ranges_of_different_equipment_are_not_added_up(change):
    records = [read(n, **(change if n % 2 else {})) for n in range(98)]

    assert found(detect(*records), "address_sweep") == []


def rejected(*addresses: int, code: int = 2, **changes) -> list[dict]:
    requests = [read(address, **changes) for address in addresses]
    return requests + [answer(request, code) for request in requests]


def test_asking_for_addresses_that_do_not_exist():
    assert found(detect(*rejected(1, 2, 3, 4)), "address_sweep") == []

    (finding,) = found(detect(*rejected(1, 2, 3, 4, 5)), "address_sweep")

    assert finding["severity"] == "medium"
    assert finding["details"] == {
        "unit_id": 1,
        "illegal_addresses": 5,
        "illegal_addresses_threshold": 5,
    }
    assert (finding["count"], finding["evidence"]) == (5, [11, 21, 31, 41, 51])


def test_insisting_on_one_wrong_address_is_a_mistake_not_a_sweep():
    records = [record for turn in range(20) for record in rejected(7, frame=100 + 2 * turn)]

    assert found(detect(*records), "address_sweep") == []


def test_only_the_illegal_address_exception_counts():
    assert found(detect(*rejected(1, 2, 3, 4, 5, 6, code=4)), "address_sweep") == []


def test_writes_are_not_reads():
    records = [read(n, function_code=6) for n in range(60)]

    assert found(detect(*records), "address_sweep") == []


def refused(*functions: int, code: int = 1, **changes) -> list[dict]:
    """Funciones que el equipo rechaza."""
    options = {"address": None, "quantity": None} | changes
    requests = [
        ask(OTHER, function_code=function, **{"frame": 10 * function} | options)
        for function in functions
    ]
    return requests + [answer(request, code) for request in requests]


def test_asking_for_functions_that_do_not_exist():
    assert found(detect(*refused(65, 66, 67, 68)), "function_scan") == []

    (finding,) = found(detect(*refused(65, 66, 67, 68, 69)), "function_scan")

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0888"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC])
    assert finding["details"] == {
        "unit_id": 1,
        "illegal_functions": [65, 66, 67, 68, 69],
        "illegal_functions_threshold": 5,
    }
    assert (finding["count"], finding["evidence"]) == (5, [650, 660, 670, 680, 690])


def test_insisting_on_one_wrong_function_is_a_mistake_not_a_scan():
    records = [record for turn in range(20) for record in refused(65, frame=100 + 2 * turn)]

    assert found(detect(*records), "function_scan") == []


def test_only_the_illegal_function_exception_counts():
    assert found(detect(*refused(65, 66, 67, 68, 69, code=2)), "function_scan") == []


@pytest.mark.parametrize("change", [{"dst_ip": PLC_2}, {"unit_id": 2}, {"src_ip": MASTER}])
def test_functions_refused_by_different_equipment_are_not_added_up(change):
    records = refused(65, 66, 67) + refused(68, 69, 70, **change)

    assert found(detect(*records), "function_scan") == []


def attempt(number: int, **changes) -> dict:
    """Conexión a un puerto distinto cada vez, sin respuesta."""
    options = {
        "first_frame": number + 1,
        "first_time": at(number),
        "dst_payload_bytes": 0,
        "stream": number,
    }
    return conversation(f"{OTHER}:50000", f"{PLC}:{number + 1}", **options | changes)


def scan(*conversations) -> list[dict]:
    return found(detect(conversations=list(conversations)), "port_scan")


def test_port_scan_threshold():
    assert scan(*[attempt(n) for n in range(9)]) == []

    (finding,) = scan(*[attempt(n) for n in range(10)])

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0846.001"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC])
    assert finding["details"] == {
        "hosts": 1,
        "ports": 10,
        "peak": 10,
        "threshold": 10,
        "window_seconds": 600,
    }
    assert (finding["count"], finding["evidence"]) == (10, list(range(1, 11)))


def test_the_same_port_on_many_hosts_is_a_scan():
    (finding,) = scan(*[attempt(n, dst_ip=f"10.0.0.{n + 100}", dst_port=502) for n in range(10)])

    assert (finding["details"]["hosts"], finding["details"]["ports"]) == (10, 1)


@pytest.mark.parametrize(
    "change",
    [
        {"dst_payload_bytes": 1},  # hubo respuesta
        {"syn_seen": False},  # no se sabe quién llamó
        {"transport": "udp"},
        {"src_ip": MASTER},
    ],
)
def test_connections_that_do_not_count_as_a_scan(change):
    assert scan(*[attempt(n, **(change if n % 2 else {})) for n in range(18)]) == []


def test_retrying_the_same_destination_is_not_a_scan():
    assert scan(*[attempt(n, dst_port=502) for n in range(40)]) == []


def test_attempts_spread_over_time_are_not_a_scan():
    assert scan(*[attempt(n, first_time=at(n * 70)) for n in range(40)]) == []


def test_slow_scan():
    # Nmap tiene un modo que prueba un puerto cada 15 segundos para pasar desapercibido.
    (finding,) = scan(*[attempt(n, first_time=at(n * 15)) for n in range(40)])

    assert finding["details"]["peak"] == 40


def test_browsing_the_internet_is_not_a_scan():
    def attempts(source, target):
        return [attempt(n, src_ip=source, dst_ip=target.format(n)) for n in range(20)]

    assert scan(*attempts("10.0.0.7", "8.8.8.{}")) == []
    assert scan(*attempts("fd00::7", "2606:4700::{}")) == []

    # Un equipo de Internet que explora, y una planta que usa direcciones públicas.
    assert len(scan(*attempts("8.8.8.8", "10.0.0.{}"))) == 1
    assert len(scan(*attempts("8.8.8.8", "8.8.4.{}"))) == 1


def test_browsing_does_not_hide_a_scan_of_the_plant():
    browsing = [attempt(n, dst_ip=f"8.8.8.{n}") for n in range(20)]

    (finding,) = scan(*browsing, *[attempt(n, dst_port=n + 900) for n in range(10)])

    assert (finding["count"], finding["target_ips"]) == (10, [PLC])


def test_port_scan_does_not_need_modbus():
    state = coverage(detect(conversations=[attempt(1)]), "port_scan")
    assert state == ("checked", None)

    udp = conversation(f"{OTHER}:50000", f"{PLC}:53", transport="udp")
    state = coverage(detect(conversations=[udp]), "port_scan")
    assert state == ("not_checked", "no hay conexiones TCP")


def asked(number: int, source=OTHER, target="10.0.0.{}", kind=arp, step=1.0, **changes) -> list:
    """Preguntas por IP que no dan señales de vida."""
    return [
        kind(source, target.format(n + 100), first_time=at(n * step), first_frame=n + 1, **changes)
        for n in range(number)
    ]


def sweep(assets=None, conversations=None, **blocks) -> list[dict]:
    return found(detect(assets=assets, conversations=conversations, **blocks), "host_sweep")


def test_host_sweep_threshold():
    assert sweep(arp=asked(9)) == []

    (finding,) = sweep(arp=asked(10))

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0846"]
    assert finding["source_ip"] == OTHER
    assert finding["target_ips"] == [f"10.0.0.{n}" for n in range(100, 110)]
    assert finding["details"] == {
        "asked": 10,
        "peak": 10,
        "threshold": 10,
        "window_seconds": 600,
    }
    assert (finding["count"], finding["evidence"]) == (10, list(range(1, 11)))


def test_slow_host_sweep():
    assert len(sweep(arp=asked(40, step=15))) == 1
    assert sweep(arp=asked(40, step=70)) == []


def test_asking_for_equipment_that_exists_is_not_a_sweep():
    """Un router pregunta cada pocos minutos por todos los equipos de su subred."""
    questions = asked(60)
    live = [question["dst_ip"] for question in questions]
    talks = [conversation(f"{ip}:5000", f"{PLC}:502", stream=n) for n, ip in enumerate(live)]
    answers = [conversation(f"{PLC}:5000", f"{ip}:80", stream=n) for n, ip in enumerate(live)]

    assert sweep(arp=questions, conversations=talks) == []
    assert sweep(arp=questions, conversations=answers) == []
    assert sweep(arp=[*questions, *[arp(ip, OTHER, request=False) for ip in live]]) == []
    assert sweep(arp=questions, icmp=[icmp(ip, OTHER, 0) for ip in live]) == []


def test_calling_an_address_does_not_prove_that_it_exists():
    questions = asked(10)
    calls = [
        conversation(f"{OTHER}:5000", f"{item['dst_ip']}:80", stream=n, dst_packets=0)
        for n, item in enumerate(questions)
    ]

    (finding,) = sweep(arp=[*questions, arp(OTHER, PLC)], conversations=calls)

    # El PLC existe solo si se le ve enviar algo.
    assert finding["details"]["asked"] == 11


def test_only_questions_about_its_own_subnet_count():
    # Durante macof, un equipo legítimo pregunta por cientos de IP inventadas.
    assert sweep(arp=asked(50, target="77.8.9.{}")) == []

    wide = Assets(zones={ip_network("10.0.0.0/16"): "OT"})
    assert sweep(arp=asked(50, target="10.0.7.{}")) == []
    assert len(sweep(arp=asked(50, target="10.0.7.{}"), assets=wide)) == 1


def test_announcements_and_answers_are_not_questions():
    assert sweep(arp=asked(50, request=False)) == []
    assert sweep(arp=[arp(f"10.0.0.{n}", f"10.0.0.{n}") for n in range(50)]) == []

    (finding,) = sweep(arp=[*asked(10), arp(OTHER, OTHER)])
    assert finding["details"]["asked"] == 10


def test_ping_sweep():
    (finding,) = sweep(icmp=asked(10, kind=icmp, target="10.9.9.{}"))
    assert finding["source_ip"] == OTHER

    assert sweep(icmp=asked(10, kind=icmp, target="8.8.8.{}")) == []  # Internet
    assert sweep(icmp=asked(10, kind=icmp, code=1)) != []
    unreachable = [icmp(OTHER, f"10.0.0.{n}", 3) for n in range(50)]
    assert sweep(icmp=unreachable) == []


def test_the_same_host_asked_both_ways_counts_once():
    assert sweep(arp=asked(9), icmp=asked(9, kind=icmp)) == []

    (finding,) = sweep(arp=asked(6), icmp=asked(6, kind=icmp, target="10.0.1.{}"))
    assert finding["count"] == 12


def test_host_sweep_of_different_origins_is_not_added_up():
    others = asked(9, source=PLC_2, kind=icmp, target="10.0.1.{}")

    assert sweep(arp=asked(9), icmp=others) == []


def test_host_sweep_coverage():
    assert coverage(detect(arp=asked(1)), "host_sweep") == ("checked", None)
    assert coverage(detect(icmp=[icmp(OTHER, PLC)]), "host_sweep") == ("checked", None)
    reason = "la captura no recoge ARP ni pings"
    assert coverage(detect(), "host_sweep") == ("not_checked", reason)


def test_a_request_that_proves_both_things_counts_once():
    (finding,) = found(detect(*rejected(*range(50))), "address_sweep")

    assert (finding["details"]["illegal_addresses"], finding["details"]["peak"]) == (50, 50)
    assert finding["count"] == 50


@pytest.mark.parametrize("source", [MASTER, STATION])
def test_exploring_is_less_serious_from_an_authorized_origin(source):
    # Un maestro que llama a equipos apagados, o una estación que lee un equipo entero.
    records = [read(n, src_ip=source) for n in range(50)]
    units = [read(1, src_ip=source, unit_id=n) for n in range(10, 30)]
    calls = [attempt(n, src_ip=source) for n in range(10)]

    def judged(assets):
        questions = asked(10, source=source)
        result = detect(*records, *units, conversations=calls, assets=assets, arp=questions)
        return {
            rule: (found(result, rule)[0]["severity"], found(result, rule)[0]["status"])
            for rule in ("address_sweep", "unit_id_sweep", "port_scan", "host_sweep")
        }

    assert set(judged(KNOWN).values()) == {("low", "unconfirmed")}
    # Sin lista de maestros no se sabe si lo está.
    assert set(judged(None).values()) == {("medium", "confirmed")}


def ask_units(number: int, step: float = 1, **changes) -> list[dict]:
    return [read(1, n * step, unit_id=n, frame=n + 1, **changes) for n in range(number)]


def test_unit_id_sweep_threshold():
    assert found(detect(*ask_units(19)), "unit_id_sweep") == []

    (finding,) = found(detect(*ask_units(20)), "unit_id_sweep")

    assert (finding["severity"], finding["status"]) == ("medium", "confirmed")
    assert finding["techniques"] == ["T0846"]
    assert (finding["source_ip"], finding["target_ips"]) == (OTHER, [PLC])
    assert finding["details"] == {"peak": 20, "threshold": 20, "window_seconds": 60}
    assert (finding["count"], finding["evidence"]) == (20, list(range(1, 11)))


def test_unit_id_sweep_with_any_function():
    assert len(found(detect(*ask_units(20, function_code=17)), "unit_id_sweep")) == 1


def test_polling_the_equipment_behind_a_gateway_is_not_a_sweep():
    assert found(detect(*ask_units(40), *ask_units(40)), "unit_id_sweep") == []


def test_unit_ids_spread_over_time_or_equipment_are_not_a_sweep():
    assert found(detect(*ask_units(40, step=4)), "unit_id_sweep") == []

    other = [record | {"dst_ip": PLC_2} for record in ask_units(38)[19:]]
    assert found(detect(*ask_units(19), *other), "unit_id_sweep") == []
