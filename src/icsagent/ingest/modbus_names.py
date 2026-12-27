"""Nombres de las funciones Modbus según "MODBUS Application Protocol Specification V1.1b3"."""

FUNCTIONS = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    7: "Read Exception Status",
    8: "Diagnostics",
    11: "Get Comm Event Counter",
    12: "Get Comm Event Log",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    17: "Report Server ID",
    20: "Read File Record",
    21: "Write File Record",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    24: "Read FIFO Queue",
    43: "Encapsulated Interface Transport",
}

# (función, subfunción). En la 43 la subfunción es el tipo MEI.
SUBFUNCTIONS = {
    (8, 0): "Return Query Data",
    (8, 1): "Restart Communications Option",
    (8, 2): "Return Diagnostic Register",
    (8, 3): "Change ASCII Input Delimiter",
    (8, 4): "Force Listen Only Mode",
    (8, 10): "Clear Counters and Diagnostic Register",
    (8, 11): "Return Bus Message Count",
    (8, 12): "Return Bus Communication Error Count",
    (8, 13): "Return Bus Exception Error Count",
    (8, 14): "Return Server Message Count",
    (8, 15): "Return Server No Response Count",
    (8, 16): "Return Server NAK Count",
    (8, 17): "Return Server Busy Count",
    (8, 18): "Return Bus Character Overrun Count",
    (8, 20): "Clear Overrun Counter and Flag",
    (43, 13): "CANopen General Reference",
    (43, 14): "Read Device Identification",
}

# Objetos de la función 43/14, "Read Device Identification".
IDENTITY_OBJECTS = {
    0: "vendor_name",
    1: "product_code",
    2: "revision",
    3: "vendor_url",
    4: "product_name",
    5: "model_name",
    6: "user_application_name",
}
