"""Samsung Tizen connections through the system SDB client."""

import configparser
import ipaddress
import os
import re
import subprocess
import textwrap
import uuid
from collections import namedtuple

from .command_log import log_command


DEFAULT_PORT = 26101
Device = namedtuple("Device", "serial state model")


def _process_options(command):
    log_command(command)
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _run(*args, timeout=5):
    command = ["sdb", *args]
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=timeout, **_process_options(command)
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip()
                           or f"SDB {args[0]} failed.")
    return result.stdout.strip()


def get_version():
    try:
        output = _run("version")
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return "not found"
    match = re.search(r"\bversion\s+(\S+)", output, re.IGNORECASE)
    return match.group(1) if match else (output.splitlines()[0] if output else "not found")


def list_devices():
    devices = []
    for line in _run("devices").splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) >= 2 and fields[1] in ("device", "unauthorized", "offline", "authorizing"):
            devices.append(Device(fields[0], fields[1], fields[2] if len(fields) == 3 else "-"))
    return devices


def connection_address(address, port):
    address = ipaddress.ip_address(address)
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{host}:{port}"


def connect_device(serial):
    host, _, port = serial.rpartition(":")
    target = host if port == str(DEFAULT_PORT) else serial
    _run("connect", target)


def find_device(serial):
    host, _, port = serial.rpartition(":")
    for entry in list_devices():
        if entry.serial == serial:
            return entry
        entry_host, _, entry_port = entry.serial.rpartition(":")
        if port and entry_port == port:
            try:
                if ipaddress.ip_address(entry_host.strip("[]")) == ipaddress.ip_address(host.strip("[]")):
                    return entry
            except ValueError:
                continue
    return None


def _read_info(entry, *args):
    try:
        return _run("-s", entry.serial, *args)
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return ""


def get_serial_number(entry):
    """Read the hardware serial stored in Samsung's factory data."""
    value = _read_info(entry, "shell", "cat /csa/imei/serialno.dat").strip("\x00\r\n\t ")
    if re.fullmatch(r"[A-Z0-9]{11}", value) and value != "00000000000":
        return value
    return None


def _fallback_uuid(entry, wifi_mac, tizen_id):
    if wifi_mac and _read_info(entry, "shell", "cat /sys/class/net/wlan0/addr_assign_type") == "0":
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:alex:tizen:wifi:{wifi_mac}"))
    if tizen_id:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:alex:tizen:id:{tizen_id}"))

    mmc_type = _read_info(entry, "shell", "cat /sys/block/mmcblk0/device/type")
    if mmc_type == "MMC":
        cid = _read_info(entry, "shell", "cat /sys/block/mmcblk0/device/cid").lower()
        if re.fullmatch(r"[a-f0-9]{32}", cid) and cid not in ("0" * 32, "f" * 32):
            return str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:alex:tizen:emmc:{cid}"))
    return str(uuid.uuid4())


def _parse_fields(output, separator):
    fields = {}
    for line in output.splitlines():
        key, found, value = line.partition(separator)
        if found:
            fields[key.strip()] = value.strip().strip("\"'")
    return fields


def _disk_info(output):
    # Match the size columns even if df puts the filesystem on its own line.
    size = r"\d+(?:[.,]\d+)?[KMGTPE]?"
    match = re.search(rf"\s({size})[ \t]+({size})[ \t]+({size})[ \t]+(\d+)%[ \t]+", output)
    if not match:
        return "-", "-", "-", "-"
    total, used, free, percent = match.groups()
    filled = min(26, int(percent) * 26 // 100)
    bar = "▓" * filled + "░" * (26 - filled)
    sizes = [re.sub(r"([KMGTPE])$", r" \1B", value) if value[-1].isalpha()
             else f"{value} B" for value in (total, used, free)]
    return bar, *sizes


def get_device_info(entry, cancelled=None):
    """Return the sidebar text, device identifier and report fields."""
    results = []
    for args in (
        ("capability",),
        ("shell", "cat /etc/os-release"),
        ("shell", "cat /etc/info.ini"),
        ("shell", "cat /sys/class/net/wlan0/address"),
        ("shell", "df -h /opt/usr"),
        ("shell", "cat /opt/etc/sysinfo/tizenid"),
    ):
        if cancelled is not None and cancelled.is_set():
            return None
        results.append(_read_info(entry, *args))
    capabilities, release, info_ini, wifi_mac, disk, tizen_id = results
    if cancelled is not None and cancelled.is_set():
        return None
    serial_number = get_serial_number(entry)
    wifi_mac = wifi_mac.upper()
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", wifi_mac) or wifi_mac in (
        "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF",
    ):
        wifi_mac = ""
    tizen_id = tizen_id.strip("\x00\r\n\t ")
    if not re.fullmatch(r"[A-Za-z0-9._+/=\-]{8,}", tizen_id) or set(tizen_id) == {"0"}:
        tizen_id = ""
    fallback_uuid = None if serial_number else _fallback_uuid(entry, wifi_mac, tizen_id)
    capabilities = _parse_fields(capabilities, ":")
    release = _parse_fields(release, "=")
    firmware = configparser.ConfigParser(interpolation=None)
    try:
        firmware.read_string(info_ini)
        build = firmware.get("Version", "Build", fallback="").rstrip(";").strip()
    except configparser.Error:
        build = ""

    name = capabilities.get("device_name", "")
    model = re.sub(r"\s+\(\d+\)$", "", name)
    vendor = capabilities.get("vendor_name", "")
    if model and vendor and not model.casefold().startswith(vendor.casefold() + " "):
        model = f"{vendor} {model}"
    if entry.model == "SM-R845F":
        model = "Samsung Galaxy Watch3"
    os_id = release.get("ID", "")
    os_name = "Tizen" if os_id.casefold() == "tizen" else os_id
    software = " ".join(filter(None, (os_name, release.get("VERSION_ID"))))
    imei = capabilities.get("imei", "")
    bar, total, used, free = _disk_info(disk)
    rows = (
        ("Model", model),
        ("Name", name),
        ("Product", entry.model),
        ("Class", capabilities.get("profile_name")),
        ("Software", software),
        ("Build-Nr", build or release.get("BUILD_ID")),
        ("ABI", capabilities.get("cpu_arch")),
        ("Serialnr", serial_number),
        ("IMEI", imei if re.fullmatch(r"[0-9]{15}", imei) else "-"),
        ("Wifi MAC", wifi_mac),
        ("Disk Use", bar),
        ("Data", total),
        ("Used", used),
        ("Free", free),
    )
    if fallback_uuid:
        rows += (("Device UUID", fallback_uuid),)
    info = ["Device is authorized ✔", ""]
    for label, value in rows:
        label = f"{label}:"
        lines = textwrap.wrap(value or "-", width=26, break_on_hyphens=False)
        info.append(f"{label:13}\t" + ("\n" + " " * 13 + "\t").join(lines))
    fields = dict(rows)
    fields["Platform"] = os_name
    fields["Tizen-ID"] = tizen_id
    return "\n".join(info), serial_number or fallback_uuid, fields


def _parse_packages(output):
    packages = []
    package_type = re.compile(r"^\s*(.*?)\s*\bpkg_type\s*\[([^]]+)\]")
    field = re.compile(r"\b(pkgid|name|version|storage)\s*\[(.*?)\](?=\s+\w+\s*\[|\s*$)")
    for line in output.splitlines():
        match = package_type.match(line)
        if not match or match[2].strip() not in ("tpk", "wgt"):
            continue
        fields = {key: value.strip() for key, value in field.findall(line[match.end():])}
        if fields.get("pkgid"):
            packages.append((fields.get("name") or "-", fields["pkgid"],
                             fields.get("version") or "-", match[1].strip() or "-"))
    return packages


def build_device_report(entry, fields):
    report = ["## DEVICE ##", ""]
    for label, key in (
        ("Model-Nr", "Model"),
        ("Dev-Name", "Name"),
        ("Product", "Product"),
        ("Platform", "Platform"),
        ("Software", "Software"),
        ("Build-Nr", "Build-Nr"),
        ("Language", "Language"),
        ("Serialnr", "Serialnr"),
        ("Wifi MAC", "Wifi MAC"),
        ("BT-MAC", "BT-MAC"),
        ("Data", "Data"),
        ("Free Space", "Free"),
        ("Tizen-ID", "Tizen-ID"),
        ("IMEI", "IMEI"),
    ):
        report.append(f"{label + ':':12}{fields.get(key) or '-'}")
    if "Device UUID" in fields:
        report.append(f"Device UUID: {fields['Device UUID']}")
    report.extend(("", "## SIM-Info ##", ""))
    for label in ("ICCID", "IMSI", "NMBR", "PROV"):
        report.append(f"{label + ':':8}{fields.get(label) or '-'}")

    report.extend(("", "## Installed Apps ##", ""))
    try:
        output = _run("-s", entry.serial, "shell", "pkgcmd -l", timeout=15)
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        report.append("Application list unavailable")
    else:
        packages = _parse_packages(output)
        if packages:
            rows = [("app name", "pkgid", "version", "type"), *packages]
            name_width, id_width, version_width, _ = (max(map(len, column)) for column in zip(*rows))
            for name, pkgid, version, category in rows:
                report.append(f"{name:{name_width}}\t{pkgid:{id_width}}\t{version:{version_width}}\t{category}")
        else:
            report.append("None")
    return "\n".join(report) + "\n"
