"""ESPHome external component: Flic Twists rechtstreeks op de ESP32 (meerdere per ESP32)."""

import esphome.codegen as cg
from esphome.components import (
    binary_sensor,
    button,
    esp32_ble,
    esp32_ble_client,
    esp32_ble_tracker,
    event,
    number,
    sensor,
)
from esphome.components.esp32_ble import BTLoggers
import esphome.config_validation as cv
from esphome.const import (
    CONF_DEVICE_ID,
    CONF_ID,
    CONF_MAC_ADDRESS,
    CONF_NAME,
    DEVICE_CLASS_BUTTON,
    DEVICE_CLASS_CONNECTIVITY,
    DEVICE_CLASS_SIGNAL_STRENGTH,
    UNIT_DECIBEL_MILLIWATT,
    DEVICE_CLASS_VOLTAGE,
    ENTITY_CATEGORY_CONFIG,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
    UNIT_PERCENT,
    UNIT_VOLT,
)
import esphome.final_validate as fv

AUTO_LOAD = ["esp32_ble_client", "event", "number", "sensor", "binary_sensor", "button"]
DEPENDENCIES = ["esp32_ble_tracker"]
CODEOWNERS = []
# Meerdere Twists per ESP32: flic_twist is een lijst, elk item één Twist.
MULTI_CONF = True

CONF_BUTTON = "button"
CONF_TWIST_POSITION = "twist_position"
CONF_PUSH_TWIST_POSITION = "push_twist_position"
CONF_BATTERY = "battery"
CONF_CONNECTED = "connected"
CONF_FORGET_PAIRING = "forget_pairing"
CONF_RSSI = "rssi"

# Zelfde event-types als de Flic-integratie van Home Assistant, zodat automatiseringen
# alleen een andere entity-id nodig hebben.
EVENT_TYPES = [
    "up",
    "down",
    "click",
    "double_click",
    "hold",
    "twist_increment",
    "twist_decrement",
    "push_twist_increment",
    "push_twist_decrement",
]

flic_twist_ns = cg.esphome_ns.namespace("flic_twist")
FlicTwist = flic_twist_ns.class_("FlicTwist", esp32_ble_client.BLEClientBase)
TwistPositionNumber = flic_twist_ns.class_("TwistPositionNumber", number.Number)
ForgetPairingButton = flic_twist_ns.class_("ForgetPairingButton", button.Button)

# Entiteiten die altijd aangemaakt worden, met hun standaardnaam.
DEFAULT_ENTITY_NAMES = {
    CONF_BUTTON: "Knop",
    CONF_TWIST_POSITION: "Twist position",
    CONF_PUSH_TWIST_POSITION: "Push-twist position",
    CONF_BATTERY: "Batterij",
    CONF_CONNECTED: "Verbonden",
    CONF_FORGET_PAIRING: "Koppeling vergeten",
    CONF_RSSI: "Signaalsterkte",
}

ENTITY_SCHEMAS = {
    CONF_BUTTON: event.event_schema(device_class=DEVICE_CLASS_BUTTON),
    CONF_TWIST_POSITION: number.number_schema(
        TwistPositionNumber, unit_of_measurement=UNIT_PERCENT
    ),
    CONF_PUSH_TWIST_POSITION: number.number_schema(
        TwistPositionNumber, unit_of_measurement=UNIT_PERCENT
    ),
    CONF_BATTERY: sensor.sensor_schema(
        unit_of_measurement=UNIT_VOLT,
        accuracy_decimals=2,
        device_class=DEVICE_CLASS_VOLTAGE,
        state_class=STATE_CLASS_MEASUREMENT,
        entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
    ),
    CONF_CONNECTED: binary_sensor.binary_sensor_schema(
        device_class=DEVICE_CLASS_CONNECTIVITY,
        entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
    ),
    CONF_FORGET_PAIRING: button.button_schema(
        ForgetPairingButton,
        entity_category=ENTITY_CATEGORY_CONFIG,
        icon="mdi:link-off",
    ),
    CONF_RSSI: sensor.sensor_schema(
        unit_of_measurement=UNIT_DECIBEL_MILLIWATT,
        accuracy_decimals=0,
        device_class=DEVICE_CLASS_SIGNAL_STRENGTH,
        state_class=STATE_CLASS_MEASUREMENT,
        entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
    ),
}


def _fill_entities(config):
    """Standaardentiteiten aanvullen en ze aan het apparaat van deze Twist hangen.

    Zo is per Twist alleen mac_address en (bij meerdere Twists) device_id nodig.
    """
    if not isinstance(config, dict):
        return config
    config = dict(config)
    device_id = config.get(CONF_DEVICE_ID)
    for key, name in DEFAULT_ENTITY_NAMES.items():
        entity = config.get(key)
        entity = dict(entity) if isinstance(entity, dict) else {}
        entity.setdefault(CONF_NAME, name)
        if device_id is not None:
            entity.setdefault(CONF_DEVICE_ID, device_id)
        config[key] = entity
    return config


_SCHEMA = (
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(FlicTwist),
            cv.Required(CONF_MAC_ADDRESS): cv.mac_address,
            # Apparaat (uit esphome: devices:) waar de entiteiten van deze Twist onder vallen.
            cv.Optional(CONF_DEVICE_ID): cv.string_strict,
            **{
                cv.Required(k): s
                for k, s in ENTITY_SCHEMAS.items()
            },
        }
    )
    .extend(cv.COMPONENT_SCHEMA)
    .extend(esp32_ble_tracker.ESP_BLE_DEVICE_SCHEMA)
)

CONFIG_SCHEMA = cv.All(
    _fill_entities,
    _SCHEMA,
    # Elke Twist houdt een eigen BLE-verbinding open.
    esp32_ble.consume_connection_slots(1, "flic_twist"),
)


def _final_validate(config):
    twists = fv.full_config.get().get("flic_twist", [])
    seen = {}
    for item in twists:
        mac = str(item[CONF_MAC_ADDRESS])
        if mac in seen:
            raise cv.Invalid(f"Flic Twist {mac} staat twee keer in de configuratie")
        seen[mac] = True
    if len(twists) > 1 and any(CONF_DEVICE_ID not in item for item in twists):
        raise cv.Invalid(
            "Bij meer dan één Twist heeft elke Twist een device_id nodig "
            "(anders botsen de entiteitnamen)"
        )
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


async def to_code(config):
    esp32_ble.register_bt_logger(BTLoggers.GATT)
    cg.add_define("USE_ESP32_BLE_UUID")

    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await esp32_ble_tracker.register_client(var, config)
    cg.add(var.set_address(config[CONF_MAC_ADDRESS].as_hex))
    cg.add(var.set_auto_connect(True))

    ev = await event.new_event(config[CONF_BUTTON], event_types=EVENT_TYPES)
    cg.add(var.set_button_event(ev))

    for key, mode in ((CONF_TWIST_POSITION, 0), (CONF_PUSH_TWIST_POSITION, 12)):
        num = await number.new_number(config[key], min_value=0, max_value=100, step=1)
        cg.add(num.set_parent(var, mode))
        cg.add(var.set_position_number(mode, num))

    bat = await sensor.new_sensor(config[CONF_BATTERY])
    cg.add(var.set_battery_sensor(bat))

    con = await binary_sensor.new_binary_sensor(config[CONF_CONNECTED])
    cg.add(var.set_connected_sensor(con))

    rssi = await sensor.new_sensor(config[CONF_RSSI])
    cg.add(var.set_rssi_sensor(rssi))

    btn = await button.new_button(config[CONF_FORGET_PAIRING])
    cg.add(btn.set_parent(var))
