"""Check bundled license files against the checkout before creating a release."""

import os
from pathlib import Path
import sys
import tarfile
import zipfile


EXPECTED = (
    "tots-server-x86_64-unknown-linux-gnu.tar.gz",
    "tots-client-x86_64-unknown-linux-gnu.tar.gz",
    "tots-client-aarch64-unknown-linux-gnu.tar.gz",
    "tots-client-x86_64-pc-windows-msvc.zip",
    "tots-android-multiabi.zip",
    "tots-openwrt-aarch64.tar.gz",
    "tots-openwrt-x86_64.tar.gz",
    "tots-openwrt-i386.tar.gz",
    "tots-openwrt-armv7.tar.gz",
    "tots-openwrt-armv5.tar.gz",
    "tots-openwrt-mips.tar.gz",
    "tots-openwrt-mipsel_24kc.tar.gz",
)
DOCS = ("LICENSE", "NOTICE", "illegal.lst")
ROOT = Path(__file__).resolve().parents[1]


def verify(archive, wanted):
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as bundle:
            members = bundle.infolist()
            for name, expected in wanted.items():
                matches = [m for m in members if m.filename.removeprefix("./") == name]
                # Windows checkout may convert repository text to CRLF.
                variants = (expected,)
                if archive.name.endswith("-windows-msvc.zip"):
                    variants += (expected.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"),)
                if (len(matches) != 1 or matches[0].is_dir()
                        or matches[0].file_size not in {len(v) for v in variants}
                        or bundle.read(matches[0]) not in variants):
                    raise ValueError(f"{archive.name}: missing, duplicate or incorrect {name}")
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            for name, expected in wanted.items():
                matches = [m for m in members if m.name.removeprefix("./") == name]
                if (len(matches) != 1 or not matches[0].isfile()
                        or matches[0].size != len(expected)
                        or bundle.extractfile(matches[0]).read() != expected):
                    raise ValueError(f"{archive.name}: missing, duplicate or incorrect {name}")
    print(f"{archive.name}: license files verified")


def check(directory):
    docs = {name: (ROOT / name).read_bytes() for name in DOCS}
    macos = sorted(directory.glob("tots-client-*-apple-darwin.tar.gz"))
    if os.environ.get("MACOS_PACKAGE") == "success" and not macos:
        raise ValueError("macOS packaging reported success but its archive is missing")
    for archive in [*(directory / name for name in EXPECTED), *macos]:
        prefix = "usr/share/licenses/tots-openwrt/" if archive.name.startswith("tots-openwrt-") else ""
        verify(archive, {prefix + name: contents for name, contents in docs.items()})


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]))
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        sys.exit(f"Release license check failed: {exc}")
