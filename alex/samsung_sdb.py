"""Samsung Tizen connections through the system SDB client."""

import base64
import configparser
import ipaddress
import os
import pathlib
import re
import shlex
import stat
import subprocess
import tarfile
import tempfile
import textwrap
import threading
import time
import unicodedata
import uuid
import zipfile
from collections import namedtuple
from contextlib import closing

from PIL import Image

from .command_log import log_command


DEFAULT_PORT = 26101
SCREENSHOT_DIR = "/opt/usr/home/owner/media/DCIM/Screenshots"
Device = namedtuple("Device", "serial state model")


def _process_options(command, log_call=True):
    if log_call:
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


def _dlog_lines(entry, live, stop, timeout=None):
    command = ["sdb", "-s", entry.serial, "dlog", "-v", "rwtime"]
    if live:
        command.append("-m")
    finished = threading.Event()
    timed_out = threading.Event()
    deadline = None if timeout is None else time.monotonic() + timeout
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=errors, **_process_options(command)) as process:
            def watch():
                while not finished.wait(0.1):
                    expired = deadline is not None and time.monotonic() >= deadline
                    if stop.is_set() or expired:
                        if process.poll() is None:
                            if expired and not stop.is_set():
                                timed_out.set()
                            process.kill()
                        return

            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            try:
                for line in process.stdout:
                    if stop.is_set():
                        break
                    if line.endswith(b"\n"):
                        yield line.rstrip(b"\r\n")
                process.wait()
                if timed_out.is_set():
                    raise TimeoutError("The DLOG stream did not reach its end marker in time.")
                if process.returncode and not stop.is_set():
                    errors.seek(0)
                    raise RuntimeError(errors.read().decode("utf-8", errors="replace").strip()
                                       or f"SDB DLOG exited with status {process.returncode}.")
            finally:
                finished.set()
                if process.poll() is None:
                    process.kill()
                watcher.join()


def save_dlog(entry, destination, live, stop, on_entries):
    marker = None
    if not live:
        with closing(_dlog_lines(entry, True, stop, timeout=30)) as lines:
            for line in lines:
                if re.match(rb"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", line):
                    marker = line
                    break
        if stop.is_set():
            return
        if marker is None:
            raise RuntimeError("The live DLOG stream did not provide an end marker.")

    count = 0
    updated = time.monotonic()
    with open(destination, "w", encoding="utf-8", newline="\n") as output:
        with closing(_dlog_lines(entry, live, stop, timeout=None if live else 120)) as lines:
            for line in lines:
                output.write(line.decode("utf-8", errors="replace") + "\n")
                count += 1
                now = time.monotonic()
                if now - updated >= 0.25:
                    output.flush()
                    on_entries(count)
                    updated = now
                if line == marker:
                    on_entries(count)
                    return
    on_entries(count)
    if not stop.is_set():
        if live:
            raise RuntimeError("The live DLOG stream ended unexpectedly.")
        raise RuntimeError("The DLOG stream ended before reaching the end marker.")


def case_device_info(entry, fields, identifier):
    info = {
        "deviceType": "watch" if fields.get("Class") == "wearable" else fields.get("Class") or "-",
        "brand": fields.get("Vendor") or "Samsung",
        "model": fields.get("Model") or entry.model,
        "OperatingSystem": "Tizen",
        "Software": fields.get("Software Version") or "-",
        "localeLanguage": fields.get("Language") or "-",
        "serialNumber": identifier,
        "storageCapacity": fields.get("Data") or "-",
    }
    for key, field in (("IMEI", "IMEI"), ("WifiAddress", "Wifi MAC"), ("BluetoothAddress", "BT-MAC")):
        if fields.get(field) not in (None, "", "-"):
            info[key] = fields[field]
    return info


def push_file(entry, source, target, progress=None, idle_timeout=45):
    """Push one file, reporting integer percentages and timing out on SDB silence."""
    command = ["sdb", "-s", entry.serial, "push", str(source), str(target)]
    finished = threading.Event()
    stalled = threading.Event()
    output = bytearray()
    last_percent = None
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, **_process_options(command)) as process:
        last_data = time.monotonic()

        def check_transfer():
            while process.poll() is None:
                remaining = idle_timeout - (time.monotonic() - last_data)
                if remaining <= 0:
                    stalled.set()
                    process.kill()
                    return
                if finished.wait(remaining):
                    return

        watchdog = threading.Thread(target=check_transfer, daemon=True)
        watchdog.start()
        try:
            # SDB redraws the same line with CR. Read available bytes immediately,
            # even when the next line ending is still seconds away.
            pending = b""
            while chunk := process.stdout.read1(8192):
                last_data = time.monotonic()
                output.extend(chunk)
                if progress is not None:
                    lines = re.split(rb"[\r\n]", pending + chunk)
                    pending = lines[-1]
                    for line in lines:
                        match = re.match(rb"pushed\s+.*?\t\s*(\d{1,3})%", line)
                        if match and int(match[1]) != last_percent:
                            last_percent = int(match[1])
                            progress(last_percent)
            process.wait()
        finally:
            finished.set()
            if process.poll() is None:
                process.kill()
            watchdog.join()
    if stalled.is_set():
        raise TimeoutError(f"No SDB push output for {idle_timeout} seconds: {target}")
    details = output.decode("utf-8", errors="replace").strip()
    if process.returncode:
        raise RuntimeError(details or f"SDB push failed: {target}")
    return details


def _regular_files(directory):
    for root, _, names in os.walk(directory, followlinks=False):
        for name in names:
            path = pathlib.Path(root) / name
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(metadata.st_mode):
                yield path, metadata


def _pull_status(remote, current_file=None):
    root = f"...{remote[-57:]}" if len(remote) > 60 else remote
    heading = "Performing Partial Filesystem Backup" if remote == "/" else f"Pulling {root}"
    status = f"{heading}\n"
    if current_file:
        filename = f"{current_file[:56]}..." if len(current_file) > 56 else current_file
        status += f"Current File: {filename}"
    return status


def _pull_acquisition(entry, remote, destination, idle_timeout=45, progress=None):
    command = ["sdb", "-s", entry.serial, "pull", remote, str(destination)]
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, **_process_options(command, log_call=False)) as process:
            previous_size = None
            previous_file = None
            previous_files = {}
            deadline = time.monotonic() + idle_timeout
            try:
                while process.poll() is None:
                    if destination.is_dir():
                        size = 0
                        current_files = {}
                        latest_file = None
                        latest_mtime = -1
                        for path, metadata in _regular_files(destination):
                            size += metadata.st_size
                            current_files[path] = metadata.st_size
                            if previous_files.get(path) != metadata.st_size and metadata.st_mtime_ns > latest_mtime:
                                latest_file, latest_mtime = path, metadata.st_mtime_ns
                        previous_files = current_files
                        if progress and latest_file is not None and latest_file != previous_file:
                            progress(_pull_status(remote, latest_file.relative_to(destination).as_posix()))
                            previous_file = latest_file
                    else:
                        try:
                            size = destination.stat().st_size
                        except FileNotFoundError:
                            size = 0
                    if size != previous_size:
                        previous_size = size
                        deadline = time.monotonic() + idle_timeout
                    elif time.monotonic() >= deadline:
                        raise TimeoutError(f"No data received for {idle_timeout} seconds: {remote}")
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if process.poll() is None:
                    process.kill()
        output.seek(0)
        details = output.read().decode("utf-8", errors="replace")
    if process.returncode:
        raise RuntimeError(details.strip() or f"SDB pull failed: {remote}")
    return details


# The watch sends Base64 over the shell instead of raw TAR bytes. Its shell
# can insert CR before LF even when the local SDB process has no terminal.
_FILESYSTEM_TAR = r"""set -o pipefail || exit 1
cd / || exit 1
find . \( -path ./proc -o -path ./sys \) -prune -o \
    -type f -size +0c -readable ! -path '*\\*' ! -path '*:*' -printf '%n %D:%i %p\0' 2>/dev/null |
awk -v RS='\0' -v ORS='\0' '{ links=$1; inode=$2; sub(/^[0-9]+ [0-9]+:[0-9]+ /, ""); if (links == 1 || !seen[inode]++) print }' |
tar --null --no-recursion -cf - -T - 2>/dev/null |
base64 -w 76
printf '\nALEX_TAR_STATUS:%s\n' "$?"
"""


class TarTransferTimeout(TimeoutError):
    """The SDB TAR stream stopped delivering data."""


def _stream_tar(entry, destination, remote, on_received, idle_timeout=45):
    command = ["sdb", "-s", entry.serial, "shell", remote]
    finished = threading.Event()
    stalled = threading.Event()
    last_data = last_update = time.monotonic()
    size = 0
    remote_status = None
    with destination.open("xb") as archive, tempfile.TemporaryFile() as diagnostics:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=diagnostics,
                              **_process_options(command)) as process:

            def check_transfer():
                while not finished.wait(1):
                    if time.monotonic() - last_data >= idle_timeout and process.poll() is None:
                        stalled.set()
                        process.kill()
                        return

            watchdog = threading.Thread(target=check_transfer, daemon=True)
            watchdog.start()
            try:
                for raw_line in iter(lambda: process.stdout.readline(4096), b""):
                    last_data = time.monotonic()
                    line = raw_line.rstrip(b"\r\n")
                    if not line:
                        continue
                    status = re.fullmatch(rb"ALEX_TAR_STATUS:([0-9]+)", line)
                    if status and remote_status is None:
                        remote_status = int(status[1])
                        continue
                    if remote_status is not None or len(line) > 76:
                        raise ValueError("Unexpected data in the SDB TAR stream.")
                    chunk = base64.b64decode(line, validate=True)
                    archive.write(chunk)
                    size += len(chunk)
                    if last_data - last_update >= 1:
                        on_received(size)
                        last_update = last_data
                process.wait()
            finally:
                finished.set()
                if process.poll() is None:
                    process.kill()
                watchdog.join()
        if stalled.is_set():
            raise TarTransferTimeout(f"No TAR data received for {idle_timeout} seconds.")
        if process.returncode or remote_status is None:
            diagnostics.seek(0)
            details = diagnostics.read().decode("utf-8", errors="replace").strip()
            raise RuntimeError(details or "SDB ended without completing the TAR stream.")
    on_received(size)
    return remote_status


def _validate_filesystem_tar(destination):
    count = 0
    with tarfile.open(destination, "r:") as archive:
        for member in archive:
            path = pathlib.PurePosixPath(member.name)
            if (not member.isreg() or member.size <= 0 or path.is_absolute()
                    or ".." in path.parts or "\\" in member.name or ":" in member.name):
                raise ValueError(f"Unexpected member in the SDB TAR: {member.name}")
            count += 1
        archive.fileobj.seek(archive.offset)
        if archive.fileobj.read(1024) != b"\0" * 1024:
            raise ValueError("The SDB TAR is missing its end-of-archive blocks.")
    if not count:
        raise RuntimeError("No readable regular files were acquired.")


def acquire_filesystem_tar(entry, destination, progress, log, on_received):
    progress(_pull_status("/"))
    status = _stream_tar(entry, pathlib.Path(destination), _FILESYSTEM_TAR, on_received)
    progress("Checking the TAR archive ...")
    _validate_filesystem_tar(destination)
    if status:
        issue = f"The device reported incomplete filesystem coverage (exit code {status})."
        log(issue)
        return issue
    return None


def acquire_zip(entry, destination, progress, log):
    """Pull the SDB home directory and write its regular files to a ZIP."""
    destination = pathlib.Path(destination)
    home = _run("-s", entry.serial, "shell", 'printf "%s" "$HOME"')
    if not home.startswith("/") or home == "/" or "\n" in home:
        raise ValueError("SDB did not report a valid home directory.")
    progress(_pull_status(home))
    issue = None
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp_dir:
        local = pathlib.Path(temp_dir) / "home"
        try:
            details = _pull_acquisition(entry, home, local, progress=progress)
        except (TimeoutError, RuntimeError) as error:
            if "is a directory" not in str(error).lower():
                log(f"failed to pull {home}")
                raise
            details = str(error)
        diagnostics = "\n".join(line for line in details.splitlines() if "is a directory" not in line.lower())
        if re.search(r"permission denied|access denied|failed|skipped|not copied", diagnostics, re.IGNORECASE):
            issue = "SDB reported errors while pulling the home directory."
            log(f"failed to pull {home}")
        count = 0
        with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_STORED) as archive:
            for path, _ in _regular_files(local):
                relative = path.relative_to(local).as_posix()
                archive.write(path, relative)
                log(f"pulled {home}/{relative}")
                count += 1
    if not count:
        raise RuntimeError("No files were acquired. See the command log for details.")
    return issue


def _list_screenshots(entry):
    output = _run("-s", entry.serial, "shell", f"ls -lt {SCREENSHOT_DIR} && echo list-complete")
    lines = output.splitlines()
    if not lines or lines[-1] != "list-complete":
        raise RuntimeError("Could not read the screenshot directory on the device.")
    names = set()
    for line in lines[:-1]:
        columns = line.split(maxsplit=8)
        if len(columns) == 9 and columns[0].startswith("-") and re.fullmatch(r"[A-Za-z0-9._ -]+\.png", columns[8]):
            names.add(columns[8])
    return names


def take_screenshot(entry, destination):
    """Pull and verify the newly created PNG before removing it from the device."""
    destination = pathlib.Path(destination)
    if destination.exists():
        raise FileExistsError(f"Screenshot already exists: {destination.name}")
    _run("-s", entry.serial, "shell", f"mkdir -p {SCREENSHOT_DIR}")
    before = _list_screenshots(entry)
    _run("-s", entry.serial, "shell", "input_generator_tool screen_capture")

    deadline = time.monotonic() + 8
    while True:
        new_files = _list_screenshots(entry) - before
        if len(new_files) > 1:
            raise RuntimeError("More than one new screenshot appeared on the device.")
        if new_files:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("No new screenshot appeared on the device.")
        time.sleep(0.25)

    remote_path = f"{SCREENSHOT_DIR}/{new_files.pop()}"
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp_dir:
        temporary = pathlib.Path(temp_dir) / destination.name
        _run("-s", entry.serial, "pull", remote_path, str(temporary), timeout=30)
        with Image.open(temporary) as image:
            if image.format != "PNG":
                raise ValueError("The screenshot returned by SDB is not a PNG.")
            image.verify()
        temporary.replace(destination)

    quoted_path = shlex.quote(remote_path)
    try:
        removed = _run("-s", entry.serial, "shell",
                       f'if [ -f {quoted_path} ] && [ ! -L {quoted_path} ] && rm {quoted_path}; then echo removed; fi')
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        removed = ""
    if removed != "removed":
        return f"Screenshot saved locally. Could not remove {pathlib.PurePosixPath(remote_path).name} from the device."
    return None


def get_serial_number(entry):
    """Read the hardware serial stored in Samsung's factory data."""
    value = _read_info(entry, "shell", "cat /csa/imei/serialno.dat").strip("\x00\r\n\t ")
    if re.fullmatch(r"[A-Z0-9]{11}", value) and value != "00000000000":
        return value
    return None


def parse_factory_log(output):
    """Decode Samsung AT log frames and collect the last valid response per field."""
    frame = re.compile(r"^\d{8}\s+\d{2}:\d{2}:\d{2}\s*:\s*((?:0x[0-9a-f]{2}(?: |$))+)", re.IGNORECASE | re.MULTILINE)
    segments = [bytes(int(byte, 16) for byte in match.split()) for match in frame.findall(output)]
    if segments:
        output = b"".join(segments).decode("ascii", errors="replace")

    responses = {
        "IMEITEST": ("IMEI", "1", r"[0-9]{15}"),
        "SERIALNO": ("Serialnr", "1", r"[A-Z0-9]{11}"),
        "BTIDTEST": ("BT-MAC", "1", r"(?:[A-F0-9]{2}:?){5}[A-F0-9]{2}"),
        "WIFIIDRW": ("Wifi MAC", "1", r"(?:[A-F0-9]{2}:?){5}[A-F0-9]{2}"),
        "PRODCODE": ("Product Code", "1", r"[A-Z0-9][A-Z0-9-]+"),
        "CONTROLN": ("Control Number", "1", r"[A-Z0-9]{8,}"),
        "SIMDETEC": ("ICCID (historical)", "0", r"89(?:[0-9]{17,20}|[0-9]{30})"),
    }
    fields = {}
    for line in output.splitlines():
        match = re.fullmatch(r"\s*\+([A-Z]+):\s*([0-9]+),\s*([^,]+?)\s*", line, re.IGNORECASE)
        if not match or match[1].upper() not in responses:
            continue
        field, mode, pattern = responses[match[1].upper()]
        value = match[3].upper()
        if match[2] != mode or not re.fullmatch(pattern, value) or set(value.replace(":", "")) == {"0"}:
            continue
        if field in ("BT-MAC", "Wifi MAC"):
            value = ":".join(re.findall(r"[A-F0-9]{2}", value))
            if value == "FF:FF:FF:FF:FF:FF":
                continue
        fields[field] = value
    for block in re.findall(r"^\+HWPARAMD:\s*1,\[HEAD\]([\s\S]*?)(?=^[ \t]*(?:OK\b|ERROR\b|AT\+|\+[A-Z]+:)|\Z)", output, re.MULTILINE):
        soc = re.search(r'"COMPID"\s*:\s*"AP"[^{}]*?"ATVAL"\s*:\s*\{([A-Za-z0-9 ._+-]+)\}', block)
        if soc:
            fields["SoC"] = soc[1].strip()
    return fields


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
        ("shell", "busctl --system get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 Address"),
        ("shell", "df -h /opt/usr"),
        ("shell", "cat /opt/etc/sysinfo/tizenid"),
        ("shell", "cat /sys/devices/soc0/soc_id"),
        ("shell", "cat /csa/factory/atd.log"),
    ):
        if cancelled is not None and cancelled.is_set():
            return None
        results.append(_read_info(entry, *args))
    capabilities, release, info_ini, wifi_mac, bt_address, disk, tizen_id, soc_id, factory_log = results
    if cancelled is not None and cancelled.is_set():
        return None
    factory = parse_factory_log(factory_log)
    serial_number = get_serial_number(entry) or factory.get("Serialnr")
    wifi_mac = wifi_mac.upper()
    mac_pattern = r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}"
    if not re.fullmatch(mac_pattern, wifi_mac) or wifi_mac in (
        "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF",
    ):
        wifi_mac = ""
    bt_match = re.fullmatch(rf's\s+"({mac_pattern})"', bt_address, re.IGNORECASE)
    b_mac = bt_match[1].upper() if bt_match else ""
    if b_mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        b_mac = ""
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
    software_version = release.get("VERSION_ID")
    software = " ".join(filter(None, (os_name, software_version)))
    imei = capabilities.get("imei", "")
    if not re.fullmatch(r"[0-9]{15}", imei) or imei == "0" * 15:
        imei = factory.get("IMEI")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]*", soc_id):
        soc_id = factory.get("SoC")
    product = entry.model
    if not product or product.lower() in ("-", "unknown"):
        product = factory.get("Product Code")
    bar, total, used, free = _disk_info(disk)
    rows = (
        ("Model", model),
        ("Name", name),
        ("Product", product),
        ("SoC", soc_id),
        ("Class", capabilities.get("profile_name")),
        ("Software", software),
        ("Build-Nr", build or release.get("BUILD_ID")),
        ("Arch", capabilities.get("cpu_arch")),
        ("Serialnr", serial_number),
        ("IMEI", imei),
        ("Wifi MAC", wifi_mac or factory.get("Wifi MAC")),
        ("BT-MAC", b_mac or factory.get("BT-MAC") or "-"),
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
    fields["Software Version"] = software_version
    fields["Vendor"] = vendor
    fields["Tizen-ID"] = tizen_id
    for key in ("Product Code", "Control Number", "ICCID (historical)"):
        if key in factory:
            fields[key] = factory[key]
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


def list_packages(entry):
    return _parse_packages(_run("-s", entry.serial, "shell", "pkgcmd -l", timeout=15))


def _display_width(value):
    return sum(
        2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        for char in value
        if unicodedata.category(char) not in ("Cf", "Mn", "Me")
    )


def build_device_report(entry, fields):
    report = ["## DEVICE ##", ""]
    for label, key in (
        ("Model-Nr", "Model"),
        ("Dev-Name", "Name"),
        ("Product", "Product"),
        ("SoC", "SoC"),
        ("Arch", "Arch"),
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
        if label == "ICCID" and fields.get("ICCID (historical)"):
            report.append(f"ICCID (historical): {fields['ICCID (historical)']}")

    report.extend(("", "## Installed Apps ##", ""))
    try:
        packages = list_packages(entry)
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        report.append("Application list unavailable")
    else:
        if packages:
            rows = [("app name", "pkgid", "version", "type"), *packages]
            widths = [max(map(_display_width, column)) for column in list(zip(*rows))[:3]]
            for row in rows:
                columns = [value + " " * (width - _display_width(value))
                           for value, width in zip(row, widths)]
                report.append("\t".join([*columns, row[3]]))
        else:
            report.append("None")
    return "\n".join(report) + "\n"
