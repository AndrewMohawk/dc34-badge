#!/usr/bin/env python3
"""Install the verified DC34 Flag 1/K0 extractor and validate its output.

RRAM members are written through Boot1's acknowledged serial UF2 command.
The SPI-swap member is written through the Baochip update volume because
Boot1's serial command intentionally accepts RRAM addresses only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import plistlib
import re
import secrets
import struct
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

Serial = None
list_ports = None


def load_pyserial() -> None:
    global Serial, list_ports
    if Serial is not None:
        return
    try:
        from serial import Serial as SerialClass
        from serial.tools import list_ports as serial_list_ports
    except ImportError as error:
        raise RuntimeError(
            "pyserial is required; run: python3 -m pip install -r requirements.txt"
        ) from error
    Serial = SerialClass
    list_ports = serial_list_ports


VID = 0x1D50
BOOT_PID = 0x6196
RUN_PID = 0x6198
BAUD = 1_000_000
EXPECTED_BOARD = "Oem"
EXPECTED_BOOT1_SEMVER = "v0.10.1-0-gbcfdca404"
EXPECTED_BOOT1_DESCRIPTION = "Towards 0.10.1 beta-1"
EXPECTED_STOCK_XOUS_VERSION = "v0.10.2-beta1-71-gf3e687b2b"

UF2_MAGIC0 = 0x0A324655
UF2_MAGIC1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAGS = 0x00002000
UF2_FAMILY = 0xA7D76373
UF2_PAYLOAD_SIZE = 256
RRAM_MIN = 0x60060000
RRAM_MAX = 0x603DA000

EXPECTED_ARCHIVE_SHA256 = (
    "31fc5580ee8a03438a004dd2b28512b8f0564f6ac883a159d6f758f37913b328"
)

XOUS_MEMBER = "xous_k0_flags.uf2"
SWAP_MEMBER = "swap_k0_flags.uf2"
TAIL_MEMBER = "install/01-loader-tail-activate.uf2"
ENTRY_MEMBER = "install/02-loader-entry-activate.uf2"

RESTORE_ENTRY = "restore/01-loader-entry-stock.uf2"
RESTORE_POLICY = "restore/02-loader-policy-hook-stock.uf2"
RESTORE_TAIL = "restore/03-loader-tail-stock.uf2"
STOCK_LOADER = "recovery/stock-loader.uf2"
STOCK_XOUS = "recovery/stock-xous.uf2"
STOCK_SWAP = "recovery/stock-swap-padded.uf2"

# The Boot1 volume is a synthetic FAT32 target, not general-purpose storage.
# Keep the host-side directory entry strictly 8.3 even when the archive member
# has a descriptive long name; only the UF2 records themselves are meaningful
# to Boot1.
MSC_DESTINATION = "FLASH.UF2"


MEMBER_HASHES = {
    XOUS_MEMBER: "0c43cdb2fab0b01a1ac9a1767385b82ee6f2d094beff164e316c4daa023355db",
    SWAP_MEMBER: "ff3025afd6767215589164a6999ad941b36c1bfbd10248f469ca211b11266e9a",
    TAIL_MEMBER: "8b0cd00880f7f6cc6d560a83cfd32ccb120d0af390842acc7ee1ea0723296015",
    ENTRY_MEMBER: "ca2e0aa6dd10b4c96a99c45f35bc6f5a4f39cea477eb9cbd9d8276863dba72a3",
    RESTORE_ENTRY: "6d6d3b63e85693999332a0cbefedd65c3cffc9d9127bd8460036f15c94b345b6",
    RESTORE_POLICY: "7d1dda801c5756d7d9fc56a3029742d72ce3867556fcc98f82ddc84330835e47",
    RESTORE_TAIL: "a3521f4413a68ff3005cb8dc381643066d094cec7631fc01587d02bc656b3d54",
    STOCK_LOADER: "916704a57f766b412c4e19016071a63e93c14b9a66cb1ca5d44196b11a0a3e00",
    STOCK_XOUS: "098c2566b8e2fdd9f698c478bd4deeba0c03da26cb679014a99d3951ec044a74",
    STOCK_SWAP: "ca7b8070decf726ff47a34c14ee82d19164a82f2cff4c516818857a7536930e9",
}

MEMBER_LAYOUTS = {
    XOUS_MEMBER: (12051, 0x6009FD00, 0x60391000),
    SWAP_MEMBER: (48, 0x70000000, 0x70003000),
    TAIL_MEMBER: (1, 0x6008B100, 0x6008B200),
    ENTRY_MEMBER: (1, 0x60060000, 0x60060100),
    RESTORE_ENTRY: (1, 0x60060000, 0x60060100),
    RESTORE_TAIL: (1, 0x6008B100, 0x6008B200),
    STOCK_LOADER: (690, 0x60060000, 0x6008B200),
    STOCK_XOUS: (12419, 0x6009FD00, 0x603A8000),
    STOCK_SWAP: (4592, 0x70000000, 0x7011F000),
}

UF2_ERROR = re.compile(
    rb"write error|write failed|write with error|invalid write|block ignored|"
    rb"decode error|invalid u2f|u2f query malformed",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class UsbDevice:
    port: str
    serial_number: str | None
    location: str | None


@dataclass(frozen=True)
class Uf2Record:
    index: int
    address: int
    payload_size: int
    raw: bytes


class SerialDesynchronized(RuntimeError):
    """Boot1 did not return a command delimiter; no later command is safe."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_oracle():
    try:
        from k0_oracle import self_test, verify_k0
    except ImportError as error:
        raise RuntimeError(
            "cryptography is required; run: python3 -m pip install -r requirements.txt"
        ) from error
    return self_test, verify_k0


def parse_uf2(data: bytes, label: str) -> list[Uf2Record]:
    if not data or len(data) % 512:
        raise RuntimeError(f"{label}: UF2 size is not a positive multiple of 512")
    count = len(data) // 512
    records: list[Uf2Record] = []
    addresses: set[int] = set()
    for index in range(count):
        raw = data[index * 512 : (index + 1) * 512]
        magic0, magic1, flags, address, size, block_no, total, family = struct.unpack_from(
            "<8I", raw
        )
        end_magic = struct.unpack_from("<I", raw, 508)[0]
        if (magic0, magic1, end_magic) != (
            UF2_MAGIC0,
            UF2_MAGIC1,
            UF2_MAGIC_END,
        ):
            raise RuntimeError(f"{label}: bad UF2 magic at record {index}")
        if (
            flags != UF2_FLAGS
            or size != UF2_PAYLOAD_SIZE
            or block_no != index
            or total != count
            or family != UF2_FAMILY
        ):
            raise RuntimeError(f"{label}: invalid UF2 header at record {index}")
        if address in addresses:
            raise RuntimeError(f"{label}: duplicate target address 0x{address:08x}")
        addresses.add(address)
        records.append(Uf2Record(index, address, size, raw))
    return records


def verify_layout(name: str, records: list[Uf2Record]) -> None:
    if name == RESTORE_POLICY:
        expected = [0x60073200, 0x60073400, 0x60073500, 0x60077200, 0x60077400]
        if [record.address for record in records] != expected:
            raise RuntimeError(f"{name}: unexpected restore target list")
        return
    expected_count, start, end = MEMBER_LAYOUTS[name]
    if len(records) != expected_count:
        raise RuntimeError(f"{name}: expected {expected_count} records, got {len(records)}")
    expected_addresses = range(start, end, UF2_PAYLOAD_SIZE)
    if any(record.address != address for record, address in zip(records, expected_addresses)):
        raise RuntimeError(f"{name}: target range is not exactly 0x{start:08x}..<0x{end:08x}")


def verify_archive(archive: Path) -> dict[str, bytes]:
    archive_data = archive.read_bytes()
    digest = sha256(archive_data)
    if digest != EXPECTED_ARCHIVE_SHA256:
        raise RuntimeError(f"extractor archive hash mismatch: {digest}")
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        if len(names) != len(set(names)):
            raise RuntimeError("extractor archive contains duplicate paths")
        if set(names) != set(MEMBER_HASHES):
            missing = sorted(set(MEMBER_HASHES) - set(names))
            extra = sorted(set(names) - set(MEMBER_HASHES))
            raise RuntimeError(f"extractor archive member mismatch; missing={missing}, extra={extra}")
        members = {name: bundle.read(name) for name in names}
    for name, expected_hash in MEMBER_HASHES.items():
        digest = sha256(members[name])
        if digest != expected_hash:
            raise RuntimeError(f"{name}: SHA-256 mismatch: {digest}")
        records = parse_uf2(members[name], name)
        verify_layout(name, records)
    return members


def matching_devices(pid: int) -> list[UsbDevice]:
    load_pyserial()
    return [
        UsbDevice(port.device, port.serial_number, port.location)
        for port in list_ports.comports()
        if (port.vid, port.pid) == (VID, pid) and port.device.startswith("/dev/cu.")
    ]


def device_matches(candidate: UsbDevice, expected: UsbDevice) -> bool:
    if expected.serial_number:
        return candidate.serial_number == expected.serial_number
    if expected.location:
        return candidate.location == expected.location
    return False


def wait_for_device(pid: int, timeout: float, expected: UsbDevice | None = None) -> UsbDevice:
    deadline = time.monotonic() + timeout
    last: list[UsbDevice] = []
    while time.monotonic() < deadline:
        last = matching_devices(pid)
        if expected is not None:
            last = [device for device in last if device_matches(device, expected)]
        if len(last) == 1:
            return last[0]
        if len(last) > 1:
            raise RuntimeError(f"found {len(last)} matching USB devices; select one by serial")
        time.sleep(0.1)
    qualifier = " matching the selected badge" if expected else ""
    raise TimeoutError(
        f"timed out waiting for USB {VID:04x}:{pid:04x}{qualifier}; count={len(last)}"
    )


def plist_command(*args: str) -> dict:
    return plistlib.loads(subprocess.check_output(args))


def mounted_bsd_devices() -> dict[str, Path]:
    mounts: dict[str, Path] = {}
    output = subprocess.check_output(("mount",), text=True)
    for line in output.splitlines():
        match = re.fullmatch(r"/dev/(\S+) on (.+) \([^)]*\)", line)
        if not match:
            continue
        raw_path = match.group(2)
        decoded_path = re.sub(
            r"\\([0-7]{3})", lambda value: chr(int(value.group(1), 8)), raw_path
        )
        mounts[match.group(1)] = Path(decoded_path)
    return mounts


def registry_bsd_names(identity: UsbDevice) -> set[str]:
    if not identity.serial_number:
        raise RuntimeError("selected Boot1 device has no USB serial number; refusing MSC writes")
    # On current macOS, `ioreg -r -c IOUSBHostDevice` without `-l` omits the
    # descendant properties that carry the BSD media names.  Include all
    # properties while retaining the narrow USB-device roots so every BSD
    # name remains beneath the exact VID/PID/serial-number device selected.
    roots = plistlib.loads(
        subprocess.check_output(("ioreg", "-a", "-l", "-r", "-c", "IOUSBHostDevice"))
    )
    wanted_serial = re.sub(r"[^0-9a-z]", "", identity.serial_number.lower())

    def collect(node: object) -> set[str]:
        names: set[str] = set()
        if isinstance(node, dict):
            if isinstance(node.get("BSD Name"), str):
                names.add(node["BSD Name"])
            for value in node.values():
                names.update(collect(value))
        elif isinstance(node, list):
            for value in node:
                names.update(collect(value))
        return names

    matches: list[dict] = []
    for root in roots:
        serial = root.get("USB Serial Number") or root.get("kUSBSerialNumberString")
        normalized = re.sub(r"[^0-9a-z]", "", str(serial).lower()) if serial else ""
        if (
            root.get("idVendor") == VID
            and root.get("idProduct") == BOOT_PID
            and normalized == wanted_serial
        ):
            matches.append(root)
    if len(matches) != 1:
        raise RuntimeError(
            "could not bind exactly one Baochip USB registry tree to the selected "
            f"device; matches={len(matches)}"
        )
    names = collect(matches[0])
    return names


def badge_volume(
    identity: UsbDevice, mount_if_needed: bool = True
) -> tuple[str, Path | None] | None:
    selected_bsd_names = registry_bsd_names(identity)
    tree = plist_command("diskutil", "list", "-plist", "external", "physical")
    candidates: list[str] = []
    for disk in tree.get("AllDisksAndPartitions", []):
        parent = disk.get("DeviceIdentifier")
        if parent not in selected_bsd_names:
            continue
        for partition in disk.get("Partitions", []):
            device = partition.get("DeviceIdentifier")
            if not device:
                continue
            if (
                device in selected_bsd_names
                and 100 * 1024**2 <= partition.get("Size", 0) <= 160 * 1024**2
            ):
                candidates.append(device)
    if not candidates:
        return None
    if len(candidates) != 1:
        raise RuntimeError(f"multiple Baochip update partitions found: {candidates}")
    device = candidates[0]
    mount = mounted_bsd_devices().get(device)
    if mount is None and mount_if_needed:
        subprocess.check_call(("diskutil", "mount", device), stdout=subprocess.DEVNULL)
        mount = mounted_bsd_devices().get(device)
        if mount is None:
            raise RuntimeError(f"mounted {device}, but it is absent from the mount table")
    if mount is not None:
        label = mount.name
        if not (
            label in ("NO NAME", "BAOCHIP")
            or re.fullmatch(r"(?:NO NAME|BAOCHIP) \d+", label)
        ):
            raise RuntimeError(f"unexpected Baochip update-volume mount point: {mount}")
    return device, mount


def wait_for_badge_volume(identity: UsbDevice, timeout: float) -> tuple[str, Path]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := badge_volume(identity):
            device, mount = result
            if mount is not None:
                return device, mount
        time.sleep(0.1)
    raise TimeoutError("timed out waiting for the Baochip USB update volume")


def read_until_token(serial: Serial, token: bytes, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    response = bytearray()
    while time.monotonic() < deadline:
        try:
            data = serial.read(serial.in_waiting or 1)
        except BaseException as error:
            raise SerialDesynchronized(f"Boot1 serial receive failed: {error}") from error
        if data:
            response.extend(data)
            if token in response:
                return bytes(response)
    raise SerialDesynchronized(f"Boot1 did not return token {token.decode(errors='replace')}")


def read_until_any(serial: Serial, tokens: tuple[bytes, ...], timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    response = bytearray()
    while time.monotonic() < deadline:
        try:
            data = serial.read(serial.in_waiting or 1)
        except BaseException as error:
            raise SerialDesynchronized(f"Boot1 serial receive failed: {error}") from error
        if data:
            response.extend(data)
            if any(token in response for token in tokens):
                return bytes(response)
    rendered = ", ".join(token.decode(errors="replace") for token in tokens)
    raise SerialDesynchronized(f"Boot1 did not return any terminal marker: {rendered}")


def send_echo_delimiter(serial: Serial, token: bytes, context: str, timeout: float = 3) -> bytes:
    command = b"echo " + token + b"\r"
    try:
        written = serial.write(command)
        if written != len(command):
            raise SerialDesynchronized(
                f"Boot1 {context} delimiter write was partial: {written}/{len(command)} bytes"
            )
        serial.flush()
        deadline = time.monotonic() + timeout
        response = bytearray()
        while time.monotonic() < deadline:
            data = serial.read(serial.in_waiting or 1)
            if data:
                response.extend(data)
                segments = re.split(rb"[\r\n]+", response)
                if response[-1] not in b"\r\n":
                    segments = segments[:-1]
                lines = [line.strip() for line in segments if line.strip()]
                standalone = sum(line == token for line in lines)
                echoed_command = any(line == b"echo " + token for line in lines)
                if standalone:
                    if standalone != 1 or echoed_command:
                        rendered = response.decode("utf-8", errors="replace").strip()
                        raise SerialDesynchronized(
                            f"Boot1 {context} delimiter was not one standalone, non-echoed line; "
                            f"response={rendered!r}"
                        )
                    return bytes(response)
        rendered = response.decode("utf-8", errors="replace").strip()
        raise SerialDesynchronized(
            f"Boot1 {context} delimiter was not returned as a complete standalone line; "
            f"response={rendered!r}"
        )
    except SerialDesynchronized:
        raise
    except BaseException as error:
        raise SerialDesynchronized(
            f"Boot1 {context} escaped before delimiter proof: {error}"
        ) from error


def echo_probe(serial: Serial) -> None:
    token = f"DC34_ECHO_{secrets.token_hex(8)}".encode()
    try:
        serial.reset_input_buffer()
        send_echo_delimiter(serial, token, "echo probe")
    except SerialDesynchronized:
        raise
    except BaseException as error:
        raise SerialDesynchronized(
            f"Boot1 echo probe escaped before delimiter proof: {error}"
        ) from error


def configure_boot_serial(serial: Serial) -> None:
    try:
        serial.reset_input_buffer()
        serial.reset_output_buffer()
    except BaseException as error:
        raise SerialDesynchronized(f"Boot1 serial reset failed: {error}") from error
    for _ in range(2):
        for byte in b"localecho off\r":
            try:
                if serial.write(bytes([byte])) != 1:
                    raise SerialDesynchronized("Boot1 local-echo command write was partial")
                serial.flush()
            except SerialDesynchronized:
                raise
            except BaseException as error:
                raise SerialDesynchronized(
                    f"Boot1 local-echo configuration failed: {error}"
                ) from error
    time.sleep(0.05)
    try:
        serial.reset_input_buffer()
    except BaseException as error:
        raise SerialDesynchronized(f"Boot1 serial reset failed: {error}") from error
    echo_probe(serial)


def audit_boot(serial: Serial, identity: UsbDevice, require_loader: bool) -> str:
    try:
        serial.reset_input_buffer()
    except BaseException as error:
        raise SerialDesynchronized(f"Boot1 audit input reset failed: {error}") from error
    command = b"audit\r"
    try:
        written = serial.write(command)
        if written != len(command):
            raise SerialDesynchronized(
                f"Boot1 audit write was partial: {written}/{len(command)} bytes"
            )
        serial.flush()
        # `audit` is synchronous and long-running. Sending its delimiter in the
        # same USB write can place that later packet on the endpoint while Boot1
        # is busy, where it may be dropped. Wait for audit's final source-level
        # marker, then send a separate delimiter to prove the REPL has returned.
        raw = read_until_any(
            serial,
            (
                b"Boot1 anti-rollback OK",
                b"Anti-rollback code mismatch!",
                b"Anti-rollback counter offset invalid!",
            ),
            180,
        )
        time.sleep(0.1)
        token = f"DC34_AUDIT_END_{secrets.token_hex(8)}".encode()
        raw += send_echo_delimiter(serial, token, "audit", timeout=5)
    except SerialDesynchronized:
        raise
    except BaseException as error:
        raise SerialDesynchronized(
            f"Boot1 audit escaped before delimiter proof: {error}"
        ) from error
    text = raw.decode("utf-8", errors="replace")
    required = (
        "Board type reads as:",
        "Semver is:",
        "Description is:",
        "Public serial number:",
        "Boot1:",
    )
    if any(marker not in text for marker in required):
        raise RuntimeError("Boot1 audit response was incomplete")
    if (
        text.count("Boot1 anti-rollback OK") != 1
        or "Anti-rollback code mismatch!" in text
        or "Anti-rollback counter offset invalid!" in text
    ):
        raise RuntimeError("Boot1 audit reported an anti-rollback failure")
    if "** System did not meet minimum requirements for security **" in text:
        raise RuntimeError("Boot1 audit reported a failed minimum-security check")
    if not re.search(
        r"(?m)^next stage\s+enabled\s+enabled\s+enabled\s+enabled\s*\r?$",
        text,
    ):
        raise RuntimeError("Boot1 audit did not show every next-stage key enabled")
    board = re.search(r"Board type reads as:\s*([^\r\n]+)", text)
    semver = re.search(r"Semver is:\s*([^\r\n]+)", text)
    description = re.search(r"Description is:\s*([^\r\n]+)", text)
    if not board or board.group(1).strip() != EXPECTED_BOARD:
        raise RuntimeError(f"unexpected Boot1 board identity: {board.group(1)!r}" if board else "missing board")
    if not semver or semver.group(1).strip() != EXPECTED_BOOT1_SEMVER:
        raise RuntimeError(
            f"unexpected Boot1 semver: {semver.group(1)!r}" if semver else "missing semver"
        )
    if not description or description.group(1).strip() != EXPECTED_BOOT1_DESCRIPTION:
        raise RuntimeError(
            f"unexpected Boot1 description: {description.group(1)!r}"
            if description
            else "missing description"
        )
    if require_loader and (
        "Next stage did not validate:" in text
        or not re.search(
            r"(?m)^Next stage:\s*key 2/2 \(beta\) -> 60060000\s*\r?$",
            text,
        )
    ):
        raise RuntimeError("the normalized stock loader did not validate")
    if not identity.serial_number:
        raise RuntimeError("Boot1 USB device has no serial number; identity cannot be pinned")
    public_serial = re.search(r"Public serial number:\s*([^\r\n]+)", text)
    if not public_serial:
        raise RuntimeError("Boot1 audit did not return a public serial number")
    host = re.sub(r"[^0-9a-z]", "", identity.serial_number.lower())
    device = re.sub(r"[^0-9a-z]", "", public_serial.group(1).lower())
    if not host or not device or host != device:
        raise RuntimeError("USB serial does not match the Boot1 audit serial")
    summary = []
    for marker in ("Board type reads as:", "Next stage:"):
        match = re.search(re.escape(marker) + r"[^\r\n]*", text)
        if match:
            summary.append(match.group(0).strip())
    print("Boot1 audit: " + " | ".join(summary), flush=True)
    return text




def send_uf2_record(serial: Serial, record: Uf2Record) -> None:
    # The delimiter is not optional: it proves that every byte preceding it
    # belongs to this command, so a delayed ACK can never satisfy the next one.
    # Send it only after the terminal UF2 ACK; sending both commands in one
    # multi-packet USB write can lose the later packet while Boot1 programs
    # and verifies RRAM synchronously.
    token = (
        f"DC34_UF2_{record.index:08x}_{record.address:08x}_{secrets.token_hex(4)}"
    ).encode()
    command = b"uf2 " + base64.b64encode(record.raw) + b"\r"
    try:
        written = serial.write(command)
        if written != len(command):
            raise SerialDesynchronized(
                f"Boot1 UF2 write was partial: {written}/{len(command)} bytes"
            )
        serial.flush()
        expected_ack = f"Wrote {record.payload_size} to 0x{record.address:x}".encode()
        response = read_until_token(serial, expected_ack, 10)
        time.sleep(0.02)
        response += send_echo_delimiter(serial, token, "UF2", timeout=3)
    except SerialDesynchronized:
        raise
    except BaseException as error:
        raise SerialDesynchronized(
            f"Boot1 UF2 command escaped before delimiter proof: {error}"
        ) from error
    if response.count(token) != 1:
        raise SerialDesynchronized("UF2 delimiter was echoed or duplicated")
    if UF2_ERROR.search(response):
        raise RuntimeError(
            "Boot1 reported a UF2 write/verification failure: "
            + response.decode("utf-8", errors="replace").strip()
        )
    acknowledgements = re.findall(
        rb"Wrote\s+(\d+)\s+to\s+0x([0-9a-fA-F]+)", response
    )
    if len(acknowledgements) != 1:
        raise RuntimeError(
            f"Boot1 returned {len(acknowledgements)} UF2 ACKs for record {record.index}"
        )
    size = int(acknowledgements[0][0])
    address = int(acknowledgements[0][1], 16)
    if size != record.payload_size or address != record.address:
        raise RuntimeError(
            f"Boot1 UF2 ACK mismatch: expected {record.payload_size} @ "
            f"0x{record.address:08x}, "
            f"got {size} @ 0x{address:08x}"
        )


def send_rram_member(serial: Serial, name: str, data: bytes) -> None:
    records = parse_uf2(data, name)
    for record in records:
        if not (RRAM_MIN <= record.address < RRAM_MAX):
            raise RuntimeError(f"{name}: serial RRAM target out of range: 0x{record.address:08x}")
    print(f"serial flashing {name}: {len(records)} acknowledged records", flush=True)
    for position, record in enumerate(records, 1):
        send_uf2_record(serial, record)
        if position == len(records) or position % 256 == 0:
            print(f"  {position}/{len(records)} ACKed", flush=True)



def write_swap_member(serial: Serial, identity: UsbDevice, name: str, data: bytes) -> None:
    records = parse_uf2(data, name)
    if any(not (0x70000000 <= record.address < 0x71000000) for record in records):
        raise RuntimeError(f"{name}: non-SPI target in swap image")
    if len(records) % 16:
        raise RuntimeError(f"{name}: swap record count is not a complete 4 KiB sector multiple")
    device, mount = wait_for_badge_volume(identity, 10)
    destination = mount / MSC_DESTINATION
    print(f"MSC flashing {name}: {len(records) // 16} complete SPI sectors", flush=True)
    try:
        with destination.open("wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.sync()
        subprocess.check_call(("diskutil", "unmount", device), stdout=subprocess.DEVNULL)
    except BaseException:
        subprocess.run(
            ("diskutil", "unmount", device),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        raise
    selected = wait_for_device(BOOT_PID, 5, identity)
    if selected.port != identity.port:
        raise RuntimeError(f"badge CDC path changed during swap write: {identity.port} -> {selected.port}")
    echo_probe(serial)
    print(
        "  host delivery completed and the same Boot1 CDC still responds; "
        "the signed loader/runtime remains the on-device verification",
        flush=True,
    )


def open_boot_device(expected: UsbDevice | None = None) -> tuple[UsbDevice, Serial]:
    identity = wait_for_device(BOOT_PID, 10, expected)
    if not identity.serial_number:
        raise RuntimeError("Boot1 device has no stable USB serial number; refusing to write")
    serial = Serial(identity.port, BAUD, timeout=0.05, write_timeout=2)
    try:
        configure_boot_serial(serial)
    except BaseException:
        serial.close()
        raise
    return identity, serial


def send_reset_command(serial: Serial) -> None:
    try:
        if serial.write(b"reset\r") != len(b"reset\r"):
            raise SerialDesynchronized("Boot1 reset command write was partial")
        serial.flush()
    except SerialDesynchronized:
        raise
    except BaseException as error:
        raise SerialDesynchronized(f"Boot1 reset transmit failed: {error}") from error



def restore_stock_in_session(
    serial: Serial, identity: UsbDevice, members: dict[str, bytes], boot: bool
) -> None:
    print("restoring the pinned official stock image", flush=True)
    send_rram_member(serial, RESTORE_ENTRY, members[RESTORE_ENTRY])
    send_rram_member(serial, RESTORE_POLICY, members[RESTORE_POLICY])
    send_rram_member(serial, RESTORE_TAIL, members[RESTORE_TAIL])
    send_rram_member(serial, STOCK_XOUS, members[STOCK_XOUS])
    write_swap_member(serial, identity, STOCK_SWAP, members[STOCK_SWAP])
    send_rram_member(serial, STOCK_LOADER, members[STOCK_LOADER])
    audit_boot(serial, identity, require_loader=True)
    if boot:
        send_reset_command(serial)


def install_and_boot(
    members: dict[str, bytes], expected: UsbDevice
) -> UsbDevice:
    identity, serial = open_boot_device(expected)
    writes_started = False
    entry_may_be_active = False
    reset_started = False
    try:
        audit_boot(serial, identity, require_loader=False)

        # Normalize every loader byte first. This repairs any torn prior
        # attempt and gives stage0 the exact fingerprints it was built for.
        writes_started = True
        send_rram_member(serial, STOCK_LOADER, members[STOCK_LOADER])
        audit_boot(serial, identity, require_loader=True)

        send_rram_member(serial, XOUS_MEMBER, members[XOUS_MEMBER])
        write_swap_member(serial, identity, SWAP_MEMBER, members[SWAP_MEMBER])
        send_rram_member(serial, TAIL_MEMBER, members[TAIL_MEMBER])

        # From this point onward a reset could execute stage0. Mark the state
        # before sending because a missing ACK does not prove the write failed.
        entry_may_be_active = True
        send_rram_member(serial, ENTRY_MEMBER, members[ENTRY_MEMBER])
        print("activation entry ACKed; issuing one hardware reset", flush=True)
        reset_started = True  # delivery is unknown if the following call raises
        send_reset_command(serial)
    except BaseException as error:
        if reset_started:
            print(
                "The activation entry may be active and reset-command delivery is unknown. "
                "Do not issue recovery commands in this session; detect the resulting USB mode first.",
                file=sys.stderr,
            )
        elif writes_started and not isinstance(error, SerialDesynchronized):
            print("custom-image installation failed; restoring stock now", file=sys.stderr)
            try:
                restore_stock_in_session(serial, identity, members, boot=False)
            except BaseException as recovery_error:
                print(f"automatic stock recovery also failed: {recovery_error}", file=sys.stderr)
                print("keep the badge in Boot1 and rerun with --restore-stock", file=sys.stderr)
        elif writes_started and isinstance(error, SerialDesynchronized):
            print(
                "Boot1 serial lost framing after device writes began. Keep the badge powered "
                "and in update mode; do not boot it. Re-establish Boot1, then run --restore-stock."
                + (" The activation entry may already be active." if entry_may_be_active else ""),
                file=sys.stderr,
            )
        raise
    finally:
        serial.close()
    return identity


FRAME = re.compile(
    r"DC34_EXTRACT_BEGIN=(\d+)(.*?)DC34_EXTRACT_END=\1",
    re.DOTALL,
)


def parse_frames(text: str) -> tuple[str, str] | None:
    values: dict[int, tuple[str, str]] = {}
    for sequence_text, body in FRAME.findall(text):
        flags = re.findall(r"DC34_FLAG1=([0-9a-fA-F]{64})", body)
        keys = re.findall(r"DC34_K0=([0-9a-fA-F]{64})", body)
        prefixes = re.findall(r"DC34_K0_SHA256_PREFIX=([0-9a-fA-F]{8})", body)
        if len(flags) != 1 or len(keys) != 1 or len(prefixes) != 1:
            continue
        if prefixes[0].lower() != "dca9ea49":
            continue
        sequence = int(sequence_text)
        value = (flags[0].lower(), keys[0].lower())
        if sequence in values and values[sequence] != value:
            raise RuntimeError(f"structured extraction sequence {sequence} conflicts with itself")
        values[sequence] = value
    if len(values) < 2:
        return None
    ordered = list(values.values())
    if any(value != ordered[0] for value in ordered[1:]):
        raise RuntimeError("structured extraction frames disagree")
    _, verify_k0 = load_oracle()
    verify_k0(bytes.fromhex(ordered[0][1]))
    return ordered[0]


def capture(identity: UsbDevice) -> tuple[str, str, bytes]:
    runtime = wait_for_device(RUN_PID, 180, identity)
    print(f"runtime console: {runtime.port}", flush=True)
    raw = bytearray()
    opened = time.monotonic()
    result: tuple[str, str] | None = None
    with Serial(runtime.port, BAUD, timeout=0.05, write_timeout=1) as serial:
        while time.monotonic() - opened < 120:
            if data := serial.read(serial.in_waiting or 1):
                raw.extend(data)
                text = raw.decode("utf-8", errors="replace")
                if parsed := parse_frames(text):
                    result = parsed
                    break
    text = raw.decode("utf-8", errors="replace")
    if result is None:
        errors = re.findall(r"DC34_(?:FLAG1|K0|EXTRACT)_ERROR=[^\r\n]+", text)
        suffix = f"; device errors={errors}" if errors else ""
        raise RuntimeError(f"did not capture two complete agreeing extraction frames{suffix}")
    flag1, k0 = result
    _, verify_k0 = load_oracle()
    plaintext = verify_k0(bytes.fromhex(k0))
    return flag1, k0, plaintext


def result_path(path: Path) -> Path:
    """Return a safe, unused output path outside this repository."""
    requested = path.expanduser()
    if requested.is_symlink():
        raise RuntimeError(f"refusing output symlink {requested}")
    target = requested.resolve(strict=False)
    repository = Path(__file__).resolve().parent
    parent = target.parent
    if parent == repository or repository in parent.parents:
        raise RuntimeError("refusing to store extracted values inside the repository")
    if target.exists():
        raise RuntimeError(f"refusing to overwrite {target}")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return target


def write_results(path: Path, flag1: str, k0: str, plaintext: bytes) -> None:
    """Create a private result file without following links or overwriting data."""
    target = result_path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(
            {"flag1": flag1, "k0": k0, "oracle_plaintext": plaintext.hex()},
            output,
            indent=2,
        )
        output.write("\n")


def confirm_write(serial_number: str) -> None:
    if not sys.stdin.isatty():
        raise RuntimeError("device-write confirmation requires an interactive terminal")
    prompt = f"Type the badge serial {serial_number} to continue: "
    if input(prompt).strip() != serial_number:
        raise RuntimeError("badge serial confirmation did not match")


def restore_stock(
    members: dict[str, bytes], expected: UsbDevice | None = None
) -> UsbDevice:
    identity, serial = open_boot_device(expected)
    try:
        audit_boot(serial, identity, require_loader=False)
        restore_stock_in_session(serial, identity, members, boot=True)
    finally:
        serial.close()
    return identity


def verify_stock_runtime(identity: UsbDevice, timeout: float = 30) -> UsbDevice:
    runtime = wait_for_device(RUN_PID, 180, identity)
    expected = f"Xous version: {EXPECTED_STOCK_XOUS_VERSION}".encode()
    deadline = time.monotonic() + timeout
    response = bytearray()
    with Serial(runtime.port, BAUD, timeout=0.05, write_timeout=1) as serial:
        while time.monotonic() < deadline:
            command = b"ver xous\r"
            written = serial.write(command)
            if written != len(command):
                raise RuntimeError(
                    f"runtime version command was partial: {written}/{len(command)}"
                )
            serial.flush()
            read_deadline = min(deadline, time.monotonic() + 2)
            while time.monotonic() < read_deadline:
                if data := serial.read(serial.in_waiting or 1):
                    response.extend(data)
                    if expected in response:
                        print(expected.decode(), flush=True)
                        return runtime
            # The shell may not have installed its USB keyboard listener yet.
            # Retry the harmless read-only query until the bounded deadline.
    rendered = response.decode("utf-8", errors="replace")[-1000:]
    raise RuntimeError(
        f"stock runtime did not report {EXPECTED_STOCK_XOUS_VERSION}; tail={rendered!r}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Recover K0 and Flag1 from an owned DC34 badge, then restore stock"
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=Path(__file__).with_name("dc34-k0-flags-extractor.zip"),
    )
    parser.add_argument("--output", type=Path, help="new private JSON result file")
    parser.add_argument(
        "--badge-serial",
        help="pin a physical operation to this exact Baochip USB serial",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--detect-only", action="store_true")
    mode.add_argument("--verify-artifact", action="store_true")
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--restore-stock", action="store_true")
    parser.add_argument(
        "--leave-installed",
        action="store_true",
        help="do not wait for Boot1 and restore stock after a successful extraction",
    )
    arguments = parser.parse_args()

    if arguments.leave_installed and not arguments.install:
        parser.error("--leave-installed is valid only with --install")

    if not any(
        (
            arguments.detect_only,
            arguments.verify_artifact,
            arguments.install,
            arguments.restore_stock,
        )
    ):
        parser.print_help()
        return 0

    if arguments.detect_only:
        boot_devices = matching_devices(BOOT_PID)
        runtime_devices = matching_devices(RUN_PID)
        for label, devices in (("boot", boot_devices), ("runtime", runtime_devices)):
            if not devices:
                print(f"{label}=-")
                continue
            for device in devices:
                print(f"{label} port={device.port} serial={device.serial_number or '-'}")
        volume = (
            badge_volume(boot_devices[0], mount_if_needed=False)
            if len(boot_devices) == 1
            else None
        )
        print(f"volume={volume or '-'}")
        return 0

    output: Path | None = None
    if arguments.install:
        if not arguments.badge_serial or arguments.output is None:
            parser.error("--install requires --badge-serial and --output")
        output = result_path(arguments.output)
    if arguments.restore_stock and not arguments.badge_serial:
        parser.error("--restore-stock requires --badge-serial")

    members = verify_archive(arguments.archive)
    oracle_self_test, _ = load_oracle()
    oracle_self_test()
    if arguments.verify_artifact:
        print(f"verified artifact: {arguments.archive}")
        return 0

    if arguments.restore_stock:
        expected = UsbDevice(port="", serial_number=arguments.badge_serial, location=None)
        confirm_write(arguments.badge_serial)
        identity = restore_stock(members, expected)
        verify_stock_runtime(identity)
        print("pinned official stock update restored and exact runtime version verified")
        return 0

    assert output is not None
    confirm_write(arguments.badge_serial)
    expected = UsbDevice(port="", serial_number=arguments.badge_serial, location=None)
    identity = install_and_boot(members, expected)
    try:
        flag1, k0, plaintext = capture(identity)
    except BaseException:
        try:
            wait_for_device(BOOT_PID, 3, identity)
        except BaseException:
            print(
                "Extraction failed after boot. The badge is not in Boot1, so automatic "
                "recovery cannot write it. Physically enter Boot1 update mode, then rerun "
                "this script with --restore-stock.",
                file=sys.stderr,
            )
        else:
            print("extraction failed and Boot1 is present; restoring stock automatically", file=sys.stderr)
            restored = restore_stock(members, identity)
            wait_for_device(RUN_PID, 180, restored)
            print("automatic stock recovery completed", file=sys.stderr)
        raise

    if arguments.leave_installed:
        write_results(output, flag1, k0, plaintext)
        print(f"verified extraction written to {output}")
        print("stock restoration is still required; enter Boot1 and run --restore-stock")
        return 0

    try:
        write_results(output, flag1, k0, plaintext)
        print(f"verified extraction written to {output}")
    finally:
        print("Enter Boot1 update mode now; waiting up to five minutes to restore stock.")
        wait_for_device(BOOT_PID, 300, identity)
        restored = restore_stock(members, expected)
        verify_stock_runtime(restored)
    print("verified extraction complete; pinned stock image restored")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
