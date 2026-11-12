"""Nmap XML (`-oX`) parser producing a `NetworkInventory`.

Why XML and not the terminal text: the XML schema is stable across Nmap
versions and every value sits in a named attribute, whereas the human
output changes wording and alignment and would need brittle regexes.

Safety
------
* Input size is capped before parsing.
* Any `<!ENTITY` declaration or DOCTYPE internal subset is rejected before
  the parser sees it, which removes entity-expansion attacks (billion
  laughs, external entities). Nmap's own DOCTYPE (`<!DOCTYPE nmaprun>`) has
  no internal subset and is accepted.
* Values are copied into bounded Pydantic fields; nothing from the XML is
  ever used as a command, path or identifier.
"""
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

from app.scanners.errors import InvalidScannerOutput, OutputParsingFailure
from app.scanners.inventory import HostObservation, NetworkInventory, PortObservation

MAX_XML_BYTES = 10 * 1024 * 1024
# Bounds on what one scan may report; a permitted target is at most a /24 or
# /120 and at most 1024 explicit ports, so these are generous ceilings, not
# expected values. Exceeding them means the output is not from an allowed run.
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 65535
MAX_HOSTNAMES_PER_HOST = 20
_ENTITY = re.compile(r"<!ENTITY", re.I)
_DOCTYPE_SUBSET = re.compile(r"<!DOCTYPE[^>]*\[", re.I)
_PORT_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
_HOST_STATES = {"up", "down", "unknown", "skipped"}


def _epoch(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def parse_nmap_xml(content: str, *, max_bytes: int = MAX_XML_BYTES, truncated: bool = False) -> NetworkInventory:
    if truncated:
        raise OutputParsingFailure("nmap output was truncated by the size limit; the XML is incomplete")
    if len(content.encode("utf-8", "replace")) > max_bytes:
        raise OutputParsingFailure(f"nmap output exceeds {max_bytes} bytes")
    if not content.strip():
        raise OutputParsingFailure("nmap produced no output")
    if _ENTITY.search(content) or _DOCTYPE_SUBSET.search(content):
        raise InvalidScannerOutput("nmap output contains entity declarations, which are not accepted")

    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise OutputParsingFailure(f"nmap output is not well-formed XML ({exc})") from None

    if root.tag != "nmaprun":
        raise InvalidScannerOutput(f"unexpected root element <{root.tag}>; expected <nmaprun>")

    inventory = NetworkInventory(
        scanner="nmap-discovery",
        scanner_version=(root.get("version") or None),
        started_at=_epoch(root.get("start")),
    )

    hosts: list[HostObservation] = []
    host_elements = root.findall("host")
    if len(host_elements) > MAX_HOSTS:
        raise InvalidScannerOutput(f"nmap output lists {len(host_elements)} hosts; at most {MAX_HOSTS} are accepted")
    for host_el in host_elements:
        status_el = host_el.find("status")
        state = (status_el.get("state") if status_el is not None else None) or "unknown"
        if state not in _HOST_STATES:
            raise InvalidScannerOutput(f"unknown host state '{state}'")

        address, address_type = None, "ipv4"
        for addr_el in host_el.findall("address"):
            kind = addr_el.get("addrtype", "ipv4")
            if kind in ("ipv4", "ipv6"):  # prefer the IP over a MAC address
                address, address_type = addr_el.get("addr"), kind
                break
            if address is None and kind == "mac":
                address, address_type = addr_el.get("addr"), "mac"
        if not address:
            raise InvalidScannerOutput("host element without an address")

        hostnames = [
            h.get("name", "") for h in host_el.findall("hostnames/hostname") if h.get("name")
        ]

        ports: list[PortObservation] = []
        port_elements = host_el.findall("ports/port")
        if len(port_elements) > MAX_PORTS_PER_HOST:
            raise InvalidScannerOutput(
                f"host {address} lists {len(port_elements)} ports; at most {MAX_PORTS_PER_HOST} are accepted"
            )
        for port_el in port_elements:
            state_el = port_el.find("state")
            port_state = state_el.get("state") if state_el is not None else None
            if port_state not in _PORT_STATES:
                raise InvalidScannerOutput(f"unknown port state '{port_state}'")
            protocol = port_el.get("protocol")
            if protocol not in ("tcp", "udp", "sctp"):
                raise InvalidScannerOutput(f"unknown protocol '{protocol}'")
            port_number = _int(port_el.get("portid"))
            if port_number is None:
                raise InvalidScannerOutput("port element without a numeric portid")
            service_el = port_el.find("service")
            ports.append(PortObservation(
                protocol=protocol,
                port=port_number,
                state=port_state,
                reason=state_el.get("reason") if state_el is not None else None,
                service_name=service_el.get("name") if service_el is not None else None,
                product=service_el.get("product") if service_el is not None else None,
                version=service_el.get("version") if service_el is not None else None,
                extra_info=service_el.get("extrainfo") if service_el is not None else None,
                service_confidence=_int(service_el.get("conf")) if service_el is not None else None,
            ))

        hosts.append(HostObservation(
            address=address,
            address_type=address_type,
            state=state,
            state_reason=status_el.get("reason") if status_el is not None else None,
            hostnames=hostnames[:MAX_HOSTNAMES_PER_HOST],
            ports=ports,
        ))

    inventory.hosts = hosts
    finished_el = root.find("runstats/finished")
    hosts_el = root.find("runstats/hosts")
    inventory.finished_at = _epoch(finished_el.get("time")) if finished_el is not None else None
    if hosts_el is not None:
        inventory.hosts_up = _int(hosts_el.get("up")) or 0
        inventory.hosts_down = _int(hosts_el.get("down")) or 0
        inventory.hosts_total = _int(hosts_el.get("total")) or len(hosts)
    else:
        inventory.hosts_up = sum(1 for h in hosts if h.state == "up")
        inventory.hosts_down = sum(1 for h in hosts if h.state == "down")
        inventory.hosts_total = len(hosts)
    return inventory
