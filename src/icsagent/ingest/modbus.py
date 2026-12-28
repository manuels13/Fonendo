"""Normaliza las capas Modbus de la salida `-T ek` de tshark."""

import re
from collections.abc import Collection
from dataclasses import replace

from icsagent.ingest import ek
from icsagent.ingest.modbus_names import FUNCTIONS, IDENTITY_OBJECTS, SUBFUNCTIONS
from icsagent.ingest.text import clean
from icsagent.models import ModbusRecord

MAX_IDENTITY_LENGTH = 100


def _optional_int(layer: dict, name: str) -> int | None:
    value = layer.get(f"modbus_modbus_{name}")
    return None if value is None else int(value)


def _written_values(function: int, layer: dict) -> list[int] | None:
    if function == 5 and "modbus_modbus_data" in layer:
        raw = int(layer["modbus_modbus_data"].replace(":", ""), 16)
        return [{0xFF00: 1, 0x0000: 0}.get(raw, raw)]
    if function == 15 and "modbus_modbus_bitval" in layer:
        return [int(bit) for bit in ek.as_list(layer["modbus_modbus_bitval"])]
    if function in (6, 16) and "modbus_modbus_regval_uint16" in layer:
        return [int(word) for word in ek.as_list(layer["modbus_modbus_regval_uint16"])]
    if function == 22 and "modbus_modbus_or_mask" in layer:
        return [int(layer["modbus_modbus_and_mask"]), int(layer["modbus_modbus_or_mask"])]
    # En la respuesta de la 23 los datos son los leídos, no los escritos.
    if function == 23 and "modbus_modbus_write_reference_num" in layer:
        data = bytes.fromhex(layer.get("modbus_modbus_data", "").replace(":", ""))
        return [int.from_bytes(data[i : i + 2]) for i in range(0, len(data), 2)]
    return None


def _clean(text: str) -> str:
    return clean(text, MAX_IDENTITY_LENGTH)


def _identity(function: int, layer: dict) -> dict[str, str] | None:
    """Lo que el equipo dice de sí mismo al responder a las funciones 17 y 43/14."""
    found = {}
    if function == 43:
        # tshark da los objetos conocidos como texto y los demás, aparte, en hexadecimal.
        known = iter(ek.as_list(layer.get("modbus_modbus_object_str_value")))
        others = iter(ek.as_list(layer.get("modbus_modbus_object_value")))
        for number in map(int, ek.as_list(layer.get("modbus_modbus_object_id"))):
            if number in IDENTITY_OBJECTS:
                found[IDENTITY_OBJECTS[number]] = _clean(next(known, ""))
            else:
                raw = bytes.fromhex(next(others, "").replace(":", ""))
                found[f"object_{number}"] = _clean(raw.decode("utf-8", "replace"))
    elif function == 17:
        # El formato depende del fabricante: se toma el texto legible más largo.
        data = bytes.fromhex(layer.get("modbus_modbus_data", "").replace(":", ""))
        runs = re.findall(rb"[ -~]{4,}", data)
        if runs:
            found["server_id"] = _clean(max(runs, key=len).decode("ascii"))
    return {name: text for name, text in found.items() if text} or None


def _first(*values: int | None) -> int | None:
    return next((value for value in values if value is not None), None)


def records(layers: dict, ports: Collection[int]) -> list[ModbusRecord]:
    """Un registro por PDU Modbus del paquete."""
    if "modbus" not in layers or ek.transport(layers) != "tcp":
        return []
    ends = ek.endpoints(layers, "tcp")

    is_request = ends["dst_port"] in ports
    result = []
    # Las dos listas van en el mismo orden que las PDU dentro del segmento. Una cabecera de
    # longitud 1 solo trae el unit id: no tiene PDU y descolocaría las siguientes.
    headers = [h for h in ek.as_list(layers["mbtcp"]) if int(h["mbtcp_mbtcp_len"]) > 1]
    pairs = zip(headers, ek.as_list(layers["modbus"]), strict=False)
    for header, pdu in pairs:
        if "modbus_modbus_func_code" not in pdu:  # PDU cortada
            continue
        function = int(pdu["modbus_modbus_func_code"])
        subfunction = _first(_optional_int(pdu, "diagnostic_code"), _optional_int(pdu, "mei"))
        result.append(
            ModbusRecord(
                frame=ek.frame_number(layers),
                timestamp=layers["frame"]["frame_frame_time_epoch"],
                tcp_stream=ek.stream(layers, "tcp"),
                **ends,
                transaction_id=int(header["mbtcp_mbtcp_trans_id"]),
                unit_id=int(header["mbtcp_mbtcp_unit_id"]),
                function_code=function,
                function_name=FUNCTIONS.get(function),
                subfunction=subfunction,
                subfunction_name=SUBFUNCTIONS.get((function, subfunction)),
                is_request=is_request,
                request_frame=_optional_int(pdu, "request_frame"),
                # La función 23 lee y escribe: se registra la parte de escritura.
                address=_first(
                    _optional_int(pdu, "reference_num"), _optional_int(pdu, "write_reference_num")
                ),
                quantity=_first(
                    _optional_int(pdu, "word_cnt"),
                    _optional_int(pdu, "bit_cnt"),
                    _optional_int(pdu, "write_word_cnt"),
                ),
                values=_written_values(function, pdu),
                exception_code=_optional_int(pdu, "exception_code"),
                identity=None if is_request else _identity(function, pdu),
            )
        )
    return result


def merge(records: list[ModbusRecord], recovered: list[ModbusRecord]) -> list[ModbusRecord]:
    """Une dos lecturas. Un mensaje que está en las dos se toma de la segunda, más completa."""

    def key(record: ModbusRecord) -> tuple:
        return record.frame, record.is_request, record.transaction_id, record.function_code

    repeated = set(map(key, recovered))
    others = [record for record in records if key(record) not in repeated]
    return sorted(recovered + others, key=lambda record: record.frame)


def pair_exceptions(records: list[ModbusRecord]) -> list[ModbusRecord]:
    """Enlaza las excepciones con su petición, cosa que tshark no hace.

    Coinciden stream, transaction id, unit id y función, y cada petición se usa una vez.
    """
    pending: dict[tuple[int, int, int, int], int] = {}
    result = []
    for record in records:
        key = (record.tcp_stream, record.transaction_id, record.unit_id, record.function_code)
        if record.is_request:
            pending[key] = record.frame
        else:
            frame = pending.pop(key, None)
            if record.exception_code is not None and record.request_frame is None:
                record = replace(record, request_frame=frame)
        result.append(record)
    return result


class Coverage:
    """Compara los bytes TCP enviados a un puerto Modbus con los que tshark interpretó.

    tshark descarta sin avisar una orden partida dentro de su cabecera, así que la diferencia
    es la única señal. También la hay si la captura perdió segmentos o empieza a medias.
    """

    def __init__(self, ports: Collection[int]) -> None:
        self._ports = ports
        # (stream, puerto de origen) -> [primer byte, último byte, bytes interpretados]
        self._directions: dict[tuple[int, int], list[int]] = {}

    def add(self, layers: dict) -> None:
        if ek.transport(layers) != "tcp":
            return
        ends = ek.endpoints(layers, "tcp")
        tcp = ek.as_list(layers["tcp"])[-1]
        length = int(tcp.get("tcp_tcp_len", 0))
        if not length or not {ends["src_port"], ends["dst_port"]} & set(self._ports):
            return
        start = int(tcp["tcp_tcp_seq"])
        key = (ek.stream(layers, "tcp"), ends["src_port"])
        direction = self._directions.setdefault(key, [start, start, 0])
        direction[0] = min(direction[0], start)
        direction[1] = max(direction[1], start + length)
        # La longitud de la cabecera MBAP no cuenta sus 6 primeros bytes.
        direction[2] += sum(
            6 + int(header["mbtcp_mbtcp_len"])
            for header in ek.as_list(layers.get("mbtcp"))
            if "mbtcp_mbtcp_len" in header
        )

    def incomplete_streams(self) -> list[int]:
        return sorted(
            {
                stream
                for (stream, _), (first, last, parsed) in self._directions.items()
                if last - first != parsed
            }
        )
