"""K1: ZAP must not log its API key at startup (infra/zap/log4j2.properties).

Static checks of the shipped logging config and its Compose wiring. Verified
live on 2026-11-20 with throw-away ZAP 2.17.0 containers (no network, dummy
key): without the file the key appeared once in `docker logs` and once in
~/.ZAP/zap.log; with it, zero in both, and every other INFO line unchanged.
"""
import hashlib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "infra" / "zap" / "log4j2.properties"
DEFAULT_MARK = "# --- ZAP default ---\n"
ADDITION_MARK = "\n# --- VAPT360 addition (K1) ---\n"
# sha256 of ZAP 2.17.0's org/zaproxy/zap/resources/log4j2-home.properties (1274 bytes)
ZAP_DEFAULT_SHA256 = "9ad04927a524b716c1e69e0ee396d0f91ee26b1cd787960b1a14386bf15c88a5"


def _text() -> str:
    return CONFIG.read_bytes().decode("ascii").replace("\r\n", "\n")


def _properties(text: str) -> dict[str, str]:
    props = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            props[key.strip()] = value.strip()
    return props


def _levels(props: dict[str, str]) -> dict[str, str]:
    """logger name -> level, plus the root logger."""
    out = {"<root>": props["rootLogger.level"]}
    for key, value in props.items():
        if key.startswith("logger.") and key.endswith(".name"):
            prefix = key[: -len(".name")]
            out[value] = props[f"{prefix}.level"]
    return out


def test_default_section_is_zaps_own_file_byte_for_byte():
    text = _text()
    default = text[text.index(DEFAULT_MARK) + len(DEFAULT_MARK): text.index(ADDITION_MARK)]
    assert len(default.encode()) == 1274
    assert hashlib.sha256(default.encode()).hexdigest() == ZAP_DEFAULT_SHA256


def test_only_abstractparam_changes_level():
    text = _text()
    default = text[text.index(DEFAULT_MARK) + len(DEFAULT_MARK): text.index(ADDITION_MARK)]
    before, after = _levels(_properties(default)), _levels(_properties(text))
    added = {k: v for k, v in after.items() if before.get(k) != v}
    assert added == {"org.parosproxy.paros.common.AbstractParam": "warn"}
    # nothing global is weakened: root and the broad ZAP/Paros loggers stay at info
    assert after["<root>"] == "info"
    assert after["org.parosproxy.paros"] == "info" and after["org.zaproxy"] == "info"
    # appenders unchanged (stdout + rolling file)
    assert _properties(text)["rootLogger.appenderRef.stdout.ref"] == "stdout"
    assert _properties(text)["rootLogger.appenderRef.rolling.ref"] == "RollingFile"


def _java_properties_value(raw: str) -> str:
    """The value as java.util.Properties reads it (only `\\\\` escapes occur here)."""
    return raw.replace("\\\\", "\\")


def test_layouts_only_wrap_the_message_in_a_key_mask():
    text = _text()
    default = _properties(text[text.index(DEFAULT_MARK) + len(DEFAULT_MARK): text.index(ADDITION_MARK)])
    final = _properties(text)                       # later keys win, as in java.util.Properties
    mask = "{(API key incorrect or not supplied: )\\\\S+}{$1<redacted>}"
    for key, msg in (("appender.console.layout.pattern", "%msg"), ("appender.rolling.layout.pattern", "%m")):
        assert final[key] == default[key].replace(msg, "%replace{" + msg + "}" + mask), key


def test_mask_regex_hides_a_rejected_key_and_nothing_else():
    import re
    pattern = _java_properties_value(_properties(_text())["appender.console.layout.pattern"])
    regex = re.search(r"%replace\{%msg\}\{(.+?)\}\{(.+?)\}%n$", pattern)
    rx, repl = regex.group(1), regex.group(2).replace("$1", r"\1")
    leaked = "API key incorrect or not supplied: 0123456789abcdef0123456789abcdef in request from 172.25.0.3"
    masked = re.sub(rx, repl, leaked)
    assert masked == "API key incorrect or not supplied: <redacted> in request from 172.25.0.3"
    assert "0123456789abcdef" not in masked
    other = "Setting config api.addrs.addr.name = .* was null"
    assert re.sub(rx, repl, other) == other


def test_addition_keeps_warnings_and_errors():
    assert _levels(_properties(_text()))["org.parosproxy.paros.common.AbstractParam"] not in ("off", "fatal", "error")


def _zap_service() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["zap"]


def test_compose_mounts_the_config_read_only():
    assert "./infra/zap/log4j2.properties:/opt/vapt360-zap/log4j2.properties:ro" in _zap_service()["volumes"]


def test_compose_installs_the_config_before_zap_starts_and_fails_closed():
    script = _zap_service()["command"][-1]
    cp = "cp /opt/vapt360-zap/log4j2.properties /home/zap/.ZAP/log4j2.properties || exit 1"
    assert cp in script
    # copied before the key is read and before ZAP is exec'd
    assert script.index(cp) < script.index("cat /run/secrets/zap_api_key") < script.index("exec zap.sh")
    # the key still never reaches argv: only -configfile carries it
    assert "api.key=" not in script.split("exec zap.sh", 1)[1]
    assert "-configfile /home/zap/.ZAP/vapt360-api.properties" in script


def test_home_tmpfs_is_still_private():
    tmpfs = _zap_service()["tmpfs"]
    assert "/home/zap/.ZAP:size=512m,uid=1000,gid=1000,mode=0700" in tmpfs
    assert _zap_service()["read_only"] is True
