#!/usr/bin/env python3
import argparse
import pathlib
import plistlib
import shutil
import struct
import subprocess
from typing import Optional


LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
MACHO64_MAGIC = 0xFEEDFACF


def align8(value: int) -> int:
    return (value + 7) & ~7


def run(
    command: list[str],
    *,
    capture: bool = False,
    cwd: Optional[pathlib.Path] = None,
) -> bytes:
    result = subprocess.run(
        command,
        check=True,
        cwd=cwd,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )
    return result.stdout or b""


def inject_dylib(binary: pathlib.Path, install_name: str) -> None:
    data = bytearray(binary.read_bytes())
    magic, _cpu, _sub, _filetype, ncmds, sizeofcmds, _flags, _reserved = (
        struct.unpack_from("<IiiIIIII", data, 0)
    )
    if magic != MACHO64_MAGIC:
        raise RuntimeError(f"unsupported Mach-O: {binary}")

    command_offset = 32
    first_section = len(data)
    present = False
    for _ in range(ncmds):
        command, command_size = struct.unpack_from("<II", data, command_offset)
        if command_size < 8 or command_offset + command_size > len(data):
            raise RuntimeError(f"invalid load command in {binary}")
        if command == LC_LOAD_DYLIB:
            name_offset = struct.unpack_from("<I", data, command_offset + 8)[0]
            start = command_offset + name_offset
            end = data.find(b"\0", start, command_offset + command_size)
            if end >= 0 and data[start:end].decode("utf-8") == install_name:
                present = True
        if command == LC_SEGMENT_64:
            section_count = struct.unpack_from("<I", data, command_offset + 64)[0]
            for index in range(section_count):
                section = command_offset + 72 + index * 80
                section_offset = struct.unpack_from("<I", data, section + 48)[0]
                if section_offset:
                    first_section = min(first_section, section_offset)
        command_offset += command_size

    if present:
        return
    encoded_name = install_name.encode("utf-8") + b"\0"
    command_size = align8(24 + len(encoded_name))
    commands_end = 32 + sizeofcmds
    if commands_end + command_size > first_section:
        raise RuntimeError(f"not enough Mach-O header padding in {binary}")
    if any(data[commands_end:commands_end + command_size]):
        raise RuntimeError(f"Mach-O header padding is not empty in {binary}")

    command = struct.pack(
        "<IIIIII",
        LC_LOAD_DYLIB,
        command_size,
        24,
        0,
        0x00010000,
        0x00010000,
    )
    command += encoded_name
    command += bytes(command_size - len(command))
    data[commands_end:commands_end + command_size] = command
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + command_size)
    binary.write_bytes(data)


def extract_entitlements(
    ldid: Optional[pathlib.Path], binary: pathlib.Path
) -> dict:
    if ldid is not None:
        output = run([str(ldid), "-e", str(binary)], capture=True)
    else:
        output = run(
            ["codesign", "-d", "--entitlements", ":-", str(binary)],
            capture=True,
        )
        start = output.find(b"<?xml")
        end = output.rfind(b"</plist>")
        if start < 0 or end < 0:
            raise RuntimeError(f"could not extract entitlements from {binary}")
        output = output[start:end + len(b"</plist>")]
    return plistlib.loads(output)


def sign_code(
    path: pathlib.Path, entitlements: Optional[pathlib.Path] = None
) -> None:
    command = ["codesign", "--force", "--sign", "-", "--timestamp=none"]
    if entitlements is not None:
        command += ["--entitlements", str(entitlements),
                    "--generate-entitlement-der"]
    command.append(str(path))
    run(command)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", type=pathlib.Path, required=True)
    parser.add_argument("--tunnel-dylib", type=pathlib.Path, required=True)
    parser.add_argument("--ui-dylib", type=pathlib.Path, required=True)
    parser.add_argument("--ldid", type=pathlib.Path)
    parser.add_argument("--work", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    args.original = args.original.resolve()
    args.tunnel_dylib = args.tunnel_dylib.resolve()
    args.ui_dylib = args.ui_dylib.resolve()
    args.work = args.work.resolve()
    args.output = args.output.resolve()
    if args.ldid is not None:
        args.ldid = args.ldid.resolve()

    if args.work.exists():
        shutil.rmtree(args.work)
    args.work.mkdir(parents=True)
    staged = args.work / "staged"
    shutil.copytree(args.original, staged, symlinks=True)

    app = staged / "Payload" / "Loon.app"
    main_binary = app / "Loon"
    extension = app / "PlugIns" / "LoonTunnelProvider.appex"
    tunnel_binary = extension / "LoonTunnelProvider"

    original_main = (
        args.original / "Payload" / "Loon.app" / "Loon"
    )
    original_tunnel = (
        args.original
        / "Payload"
        / "Loon.app"
        / "PlugIns"
        / "LoonTunnelProvider.appex"
        / "LoonTunnelProvider"
    )
    main_entitlements = extract_entitlements(args.ldid, original_main)
    tunnel_entitlements = extract_entitlements(args.ldid, original_tunnel)
    main_entitlements_path = args.work / "main.entitlements.plist"
    tunnel_entitlements_path = args.work / "tunnel.entitlements.plist"
    main_entitlements_path.write_bytes(plistlib.dumps(main_entitlements))
    tunnel_entitlements_path.write_bytes(plistlib.dumps(tunnel_entitlements))

    frameworks = app / "Frameworks"
    frameworks.mkdir(exist_ok=True)
    ui_target = frameworks / "CVE114015UI.dylib"
    tunnel_target = frameworks / "CVE114015Tunnel.dylib"
    shutil.copy2(args.ui_dylib, ui_target)
    shutil.copy2(args.tunnel_dylib, tunnel_target)

    inject_dylib(main_binary, "@executable_path/Frameworks/CVE114015UI.dylib")
    inject_dylib(
        tunnel_binary,
        "@executable_path/../../Frameworks/CVE114015Tunnel.dylib",
    )

    for signature in (
        app / "_CodeSignature",
        extension / "_CodeSignature",
    ):
        if signature.exists():
            shutil.rmtree(signature)

    sign_code(ui_target)
    sign_code(tunnel_target)
    run([
        "codesign",
        "--force",
        "--sign",
        "-",
        "--timestamp=none",
        "--entitlements",
        str(tunnel_entitlements_path),
        "--generate-entitlement-der",
        str(extension),
    ])
    run([
        "codesign",
        "--force",
        "--sign",
        "-",
        "--timestamp=none",
        "--entitlements",
        str(main_entitlements_path),
        "--generate-entitlement-der",
        str(app),
    ])

    signed_main = extract_entitlements(args.ldid, main_binary)
    signed_tunnel = extract_entitlements(args.ldid, tunnel_binary)
    if signed_main != main_entitlements:
        raise RuntimeError("main application entitlements changed")
    if signed_tunnel != tunnel_entitlements:
        raise RuntimeError("tunnel extension entitlements changed")

    run(["codesign", "--verify", "--strict", "--verbose=2", str(extension)],
        capture=True)
    run(["codesign", "--verify", "--strict", "--verbose=2", str(app)],
        capture=True)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        args.output.unlink()
    run(
        ["zip", "-qry", str(args.output.resolve()), "Payload"],
        cwd=staged,
    )


if __name__ == "__main__":
    main()
