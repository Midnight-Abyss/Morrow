#!/usr/bin/env python3
"""Acquire UF2 firmware candidates with pinned project-license evidence.

Every artifact is an unmodified upstream release binary. Only static parsing is
performed: no image is flashed, loaded or executed. The script verifies and
records each upstream project's LICENSE at the pinned revision, plus artifact
hashes and parser agreement. Bundled third-party component licensing is not
audited here, so the artifact-level license status remains unknown until that
coverage review is complete.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import struct
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import reverse_forge  # noqa: E402
from reverse_forge.domain_data_engine import BinaryDomainEngine, UF2_FAMILY_ARCHITECTURES  # noqa: E402

USER_AGENT = "Morrow-Upstream-Corpus/1.0 (+https://github.com/Midnight-Abyss/Morrow)"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_LICENSE_BYTES = 128 * 1024
UF2_MAGIC0 = 0x0A324655
UF2_MAGIC1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
RP2XXX_ABSOLUTE = 0xE48BFF57

MICROPYTHON = "https://github.com/micropython/micropython"
MIT_MARKERS = ("MIT License", "Permission is hereby granted")
GP2040_RELEASE = "https://github.com/OpenStickCommunity/GP2040-CE/releases/download/v0.8.0/"
DEBUGPROBE_RELEASE = "https://github.com/raspberrypi/debugprobe/releases/download/debugprobe-v2.3.1/"
KALUMA_RELEASE = "https://github.com/kaluma-project/kaluma/releases/download/"
TINYUF2_RELEASE = "https://github.com/adafruit/tinyuf2/releases/download/0.36.0/"

# UF2 family IDs from microsoft/uf2 utils/uf2families.json. Architecture labels are
# derived from the image itself so they cannot drift from the artifact.
UF2_ARCHITECTURES = {family_id: metadata[0] for family_id, metadata in UF2_FAMILY_ARCHITECTURES.items()}

def _source(project, tag, commit, spdx, markers, artifacts, *, organisation, lineage_root=None):
    return {
        # Family identity is the root codebase, not the repository: forks and
        # downstream builds of one codebase are not independent evidence.
        "family": lineage_root or f"https://github.com/{project}",
        "organisation": organisation,
        "project": project,
        "tag": tag,
        "revision": commit,
        "spdx": spdx,
        "license_url": f"https://raw.githubusercontent.com/{project}/{commit}/LICENSE",
        "license_markers": markers,
        "artifacts": artifacts,
    }


def _micropython(version, commit, build_date):
    name = f"RPI_PICO-{build_date}-{version}.uf2"
    return _source(
        "micropython/micropython", version, commit, "MIT", MIT_MARKERS,
        ((name, f"https://micropython.org/resources/firmware/{name}"),),
        organisation="MicroPython",
    )


# Each image is pinned to the commit its own release tag resolves to. Wireless
# (Pico W) images are not listed because they embed separately licensed vendor
# radio firmware that the project LICENSE does not cover.
SOURCES = (
    _micropython("v1.29.0", "0fd6c573ea815774668bbb16b8e197c8822368b2", "20260824"),
    _micropython("v1.28.0", "e0e9fbb17ed6fd06bb76e266ae554784c9c80804", "20260406"),
    _micropython("v1.27.0", "78ff170de9e32c79db6e64d3e33d2bd60002bdcd", "20251209"),
    _micropython("v1.26.1", "647c8b96cae7e202c7a020395b7cfe65e5b8ce04", "20250911"),
    _source(
        "adafruit/circuitpython", "11.0.0", "490c2d0460ba38a6e25a71f16db35cf96d3fe7e5",
        "MIT", ("Permission is hereby granted", "MIT"),
        tuple(
            (f"adafruit-circuitpython-{board}-en_US-11.0.0.uf2",
             f"https://downloads.circuitpython.org/bin/{board}/en_US/"
             f"adafruit-circuitpython-{board}-en_US-11.0.0.uf2")
            for board in ("raspberry_pi_pico", "adafruit_feather_rp2040", "raspberry_pi_pico2")
        ),
        organisation="Adafruit", lineage_root=MICROPYTHON,
    ),
    _source(
        "pimoroni/pimoroni-pico", "v1.29.0-2", "39b017a30717ed68e5ff15163bac89489acd09df",
        "MIT", MIT_MARKERS,
        tuple(
            (f"{board}-v1.29.0-2-pimoroni-micropython.uf2",
             "https://github.com/pimoroni/pimoroni-pico/releases/download/v1.29.0-2/"
             f"{board}-v1.29.0-2-pimoroni-micropython.uf2")
            for board in ("pico", "pico2", "tiny2350")
        ),
        organisation="Pimoroni", lineage_root=MICROPYTHON,
    ),
    _source(
        "adafruit/tinyuf2", "0.36.0", "9517e55c561416a9fa20c25edd2cbfe7fd718555",
        "MIT", MIT_MARKERS,
        tuple(
            (f"update-tinyuf2-{board}-0.36.0.uf2", f"{TINYUF2_RELEASE}update-tinyuf2-{board}-0.36.0.uf2")
            for board in ("adafruit_camera_esp32s3", "adafruit_feather_esp32s2",
                          "adafruit_feather_esp32s3", "adafruit_feather_esp32s3_tft")
        ),
        organisation="Adafruit",
    ),
    _source(
        "OpenStickCommunity/GP2040-CE", "v0.8.0", "6fbd5749cfb2f22c9d5bf5bdb9cd19f9c5f972bb",
        "MIT", MIT_MARKERS,
        tuple(
            (f"GP2040-CE_0.8.0_{board}.uf2", f"{GP2040_RELEASE}GP2040-CE_0.8.0_{board}.uf2")
            for board in ("Pico", "AdafruitKB2040", "FlatboxRev5")
        ),
        organisation="OpenStickCommunity",
    ),
    _source(
        "raspberrypi/debugprobe", "debugprobe-v2.3.1", "39e3c8d15ba36cd607a276d7dfe23bde03e88be0",
        "MIT", MIT_MARKERS,
        tuple((name, DEBUGPROBE_RELEASE + name) for name in (
            "debugprobe.uf2", "debugprobe_on_pico.uf2", "debugprobe_on_pico2.uf2")),
        organisation="Raspberry Pi",
    ),
    _source(
        "kaluma-project/kaluma", "1.2.1", "adf24de8da993b85179dd01ba9c5e027ad3c3c84",
        "Apache-2.0", ("Apache License", "Version 2.0"),
        tuple((name, KALUMA_RELEASE + "1.2.1/" + name) for name in (
            "kaluma-rp2-pico-1.2.1.uf2", "kaluma-rp2-pico2-1.2.1.uf2")),
        organisation="Kaluma",
    ),
    _source(
        "kaluma-project/kaluma", "1.1.0", "9c7fc617237dd01b9968c826920da25e6f26d601",
        "Apache-2.0", ("Apache License", "Version 2.0"),
        (("kaluma-rp2-pico-1.1.0.uf2", KALUMA_RELEASE + "1.1.0/kaluma-rp2-pico-1.1.0.uf2"),),
        organisation="Kaluma",
    ),
)


def architecture_for(family_ids: list[int]) -> str:
    if len(family_ids) != 1 or family_ids[0] not in UF2_ARCHITECTURES:
        raise ValueError(f"unrecognised UF2 family IDs: {[hex(v) for v in family_ids]}")
    if family_ids[0] == 0xE48BFF58:
        raise ValueError("RP2XXX data-partition UF2 is not executable firmware corpus evidence")
    return UF2_ARCHITECTURES[family_ids[0]]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, max_bytes: int) -> bytes:
    last_error = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=60) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise RuntimeError(f"HTTP {status} for {url}")
                body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise RuntimeError(f"download exceeds {max_bytes} bytes: {url}")
            if not body:
                raise RuntimeError(f"empty response: {url}")
            return body
        except (urllib.error.URLError, TimeoutError, RuntimeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1 + attempt)
    raise RuntimeError(f"fetch failed after three attempts: {url}: {last_error}")


def is_e10_marker(chunk: bytes) -> bool:
    """RP2350-E10 workaround block, as defined by picotool gen_abs_block()."""
    head = struct.pack("<2I", UF2_MAGIC0, UF2_MAGIC1)
    tail = struct.pack("<4I", 256, 0, 2, RP2XXX_ABSOLUTE) + b"\xef" * 256
    flags = chunk[8:12]
    tagged = flags == struct.pack("<I", 0xA000) and chunk[288:292] == struct.pack("<I", 0x9957E304)
    return chunk[:8] == head and chunk[16:288] == tail and (
        tagged or flags == struct.pack("<I", 0x2000))


def independent_uf2_profile(data: bytes) -> dict:
    """Minimal independent UF2 parser used as a structural oracle.

    It does not import Morrow code and only reads invariant fields: block magic,
    block numbering, declared block count, payload windows and family IDs. A corpus
    image must hold one family, optionally preceded by the RP2350-E10 marker.
    """
    if not data or len(data) % 512:
        raise ValueError("UF2 length must be a non-zero multiple of 512")
    marker = None
    if len(data) > 512 and is_e10_marker(data[:512]):
        marker = struct.unpack_from("<I", data, 12)[0]
        data = data[512:]
    blocks: dict[int, tuple[int, bytes]] = {}
    expected = None
    families: set[int] = set()
    for offset in range(0, len(data), 512):
        chunk = data[offset:offset + 512]
        m0, m1, flags, addr, n, no, total = struct.unpack_from("<7I", chunk, 0)
        mend = struct.unpack_from("<I", chunk, 508)[0]
        if (m0, m1, mend) != (UF2_MAGIC0, UF2_MAGIC1, UF2_MAGIC_END):
            raise ValueError(f"UF2 magic mismatch in block {offset // 512}")
        if n > 476 or total == 0 or no >= total:
            raise ValueError("invalid UF2 payload or block numbering")
        if expected is None:
            expected = total
        elif total != expected:
            raise ValueError("inconsistent UF2 total block count")
        if no in blocks:
            raise ValueError("duplicate UF2 block number")
        if flags & 0x2000:
            families.add(struct.unpack_from("<I", chunk, 28)[0])
        blocks[no] = (addr, chunk[32:32 + n])
    if expected is None or len(blocks) != expected:
        raise ValueError("UF2 block set is incomplete")
    if len(families) > 1:
        raise ValueError("corpus UF2 image spans several families")
    memory: dict[int, int] = {}
    for no in sorted(blocks):
        addr, payload = blocks[no]
        for j, value in enumerate(payload):
            address = addr + j
            if address in memory and memory[address] != value:
                raise ValueError(f"conflicting UF2 overlap at 0x{address:x}")
            memory[address] = value
    content = hashlib.sha256()
    for address in sorted(memory):
        content.update(struct.pack("<IB", address, memory[address]))
    return {
        "blocks": expected, "payload_bytes": len(memory), "family_ids": sorted(families),
        "e10_marker_address": marker, "memory_sha256": content.hexdigest(),
    }


def memory_sha256(memory: dict[int, int]) -> str:
    """Digest of every (address, byte) pair, so agreement covers content not just counts."""
    return sha256(b"".join(struct.pack("<IB", a, memory[a]) for a in sorted(memory)))


def make_evidence(
    evidence_id: str,
    digest: str,
    source_uri: str,
    revision: str,
    repository: str,
    license_basis: str,
    collected_at: str,
    analysis_revision: str,
    engine_version: str,
    oracle_version: str,
    oracle_details: str,
    artifact: dict,
    source_family_id: str,
) -> dict:
    return {
        "evidence_id": evidence_id,
        "evidence_class": "upstream_binary",
        "sha256": digest,
        "source": {
            "uri": source_uri,
            "revision_or_release": revision,
            "repository": repository,
            "build_recipe": None,
            "toolchain": None,
        },
        "license": {
            "status": "unknown",
            "identifier_or_basis": (
                license_basis
                + "; project LICENSE verified, but bundled third-party component "
                "coverage is not audited; artifact-level eligibility remains unknown"
            ),
        },
        "collected_at": collected_at,
        "analysis_runs": [{
            "morrow_commit": analysis_revision,
            "engine": "BinaryDomainEngine.parse_uf2",
            "engine_version": engine_version,
            "outcome": "completed",
            "completed_at": collected_at,
        }],
        "oracle_checks": [{
            "oracle": "independent-python-uf2-parser",
            "oracle_version": oracle_version,
            "outcome": "agree",
            "checked_at": collected_at,
            "details": oracle_details,
        }],
        "lineage": {
            "source_family_id": source_family_id,
            "build_family_id": None,
            "package_release_id": f"{repository}@{revision}",
            "parent_evidence_ids": [],
        },
        "artifact": artifact,
    }


def verify_license(source: dict, collected: dict) -> str:
    license_bytes = fetch(source["license_url"], MAX_LICENSE_BYTES)
    license_text = license_bytes.decode("utf-8", "replace")
    markers = source["license_markers"]
    if not all(marker in license_text for marker in markers):
        raise RuntimeError(f"upstream license text did not match {source['spdx']}: {source['license_url']}")
    license_digest = sha256(license_bytes)
    collected[f"{source['project']}@{source['tag']}"] = {
        "commit": source["revision"],
        "spdx": source["spdx"],
        "url": source["license_url"],
        "sha256": license_digest,
    }
    return license_digest


def acquire(output_dir: pathlib.Path, analysis_revision: str) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_dir = output_dir / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    collected_at = utc_now()
    engine_version = getattr(reverse_forge, "__version__", "unknown")
    oracle_version = sys.version.split()[0]

    evidence: list[dict] = []
    artifacts: list[dict] = []
    licenses: dict[str, dict] = {}
    seen_hashes: set[str] = set()
    families: set[str] = set()

    for source in SOURCES:
        license_digest = verify_license(source, licenses)
        for name, url in source["artifacts"]:
            data = fetch(url, MAX_ARTIFACT_BYTES)
            digest = sha256(data)
            if digest in seen_hashes:
                raise RuntimeError(f"duplicate UF2 SHA-256: {name}")
            seen_hashes.add(digest)

            profile = independent_uf2_profile(data)
            image = BinaryDomainEngine.parse_uf2(data)
            if image.blocks != profile["blocks"] or image.byte_count != profile["payload_bytes"]:
                raise RuntimeError(f"Morrow/independent UF2 disagreement: {name}")
            if [image.family_id] != profile["family_ids"]:
                raise RuntimeError(f"UF2 family ID disagreement: {name}")
            if image.e10_marker_address != profile["e10_marker_address"]:
                raise RuntimeError(f"UF2 RP2350-E10 marker disagreement: {name}")
            if memory_sha256(image.data) != profile["memory_sha256"]:
                raise RuntimeError(f"UF2 reconstructed memory disagreement: {name}")

            (artifact_dir / name).write_bytes(data)
            families.add(source["family"])
            license_basis = (
                f"{source['spdx']}; upstream LICENSE at {source['license_url']} "
                f"SHA-256 {license_digest}"
            )
            evidence.append(make_evidence(
                f"uf2:{source['project']}:{name}",
                digest,
                url,
                source["revision"],
                f"https://github.com/{source['project']}",
                license_basis,
                collected_at,
                analysis_revision,
                engine_version,
                oracle_version,
                f"blocks={profile['blocks']}; payload_bytes={profile['payload_bytes']}; "
                f"family_ids={profile['family_ids']}; e10_marker={profile['e10_marker_address']}; "
                f"memory_sha256={profile['memory_sha256']}",
                {
                    "name": name,
                    "size_bytes": len(data),
                    "format": "UF2",
                    "architecture": architecture_for(profile["family_ids"]),
                    "download_url": url,
                    "package_id": f"{source['project']}@{source['tag']}",
                    "package_version": source["tag"],
                    "member_path": None,
                    "source_path": source["license_url"],
                    "source_snapshot_sha256": license_digest,
                },
                source["family"],
            ))
            artifacts.append({
                "name": name,
                "project": source["project"],
                "source_family": source["family"],
                "tag": source["tag"],
                "revision": source["revision"],
                "architecture": architecture_for(profile["family_ids"]),
                "licence": source["spdx"],
                "sha256": digest,
                "size_bytes": len(data),
                "blocks": profile["blocks"],
                "payload_bytes": profile["payload_bytes"],
                "family_ids": profile["family_ids"],
                "e10_marker_address": profile["e10_marker_address"],
                "oracle": "agree",
                "execution_performed": False,
            })

    organisations = {s["organisation"] for s in SOURCES if s["family"] in families}
    warnings = []
    if len(organisations) < 3:
        warnings.append(
            f"families={len(families)} span only {len(organisations)} organisations "
            f"({', '.join(sorted(organisations))}); add a third-organisation source before "
            "treating this corpus as independent-family evidence"
        )
    if len(artifacts) < 10 or len(families) < 3:
        raise RuntimeError(
            f"corpus gate failed: artifacts={len(artifacts)}, families={len(families)}"
        )

    manifest = {
        "schema_version": "1.0",
        "title": "Morrow licensed UF2 upstream corpus",
        "created_at_utc": collected_at,
        "analysis_revision": analysis_revision,
        "policy": (
            "Static parsing only. No firmware image is flashed, loaded or executed. "
            "Each upstream LICENSE file is fetched at the image's own release commit and hashed. "
            "Forks and downstream builds share the source family of their root codebase. "
            "Licence status covers the project LICENSE; bundled third-party components are "
            "not individually audited."
        ),
        "counts": {
            "uf2_upstream_binary": len(artifacts),
            "distinct_source_families": len(families),
            "distinct_organisations": len(organisations),
            "distinct_sha256": len(seen_hashes),
        },
        "warnings": warnings,
        "license_evidence": licenses,
        "artifacts": artifacts,
        "evidence": evidence,
    }
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=pathlib.Path, default=pathlib.Path("build/uf2-upstream-corpus"))
    parser.add_argument("--manifest", type=pathlib.Path, default=None,
                        help="optional path to write a copy of the corpus manifest")
    parser.add_argument("--analysis-revision", default="0.0.1-local")
    args = parser.parse_args()
    manifest = acquire(args.output_dir, args.analysis_revision)
    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    (args.output_dir / "manifest.json").write_text(rendered, encoding="utf-8")
    if args.manifest is not None:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(rendered, encoding="utf-8")
    print(json.dumps({
        "counts": manifest["counts"],
        "warnings": manifest["warnings"],
        "execution_performed": False,
        "manifest": str(args.output_dir / "manifest.json"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
