#!/usr/bin/env python3
"""Prépare, vérifie et charge le bundle Docker hors ligne HK 2026."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
LOCK_PATH = ROOT / "images.lock.json"
LICENSES_PATH = ROOT / "IMAGE_LICENSES.txt"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
ENV_RE = re.compile(r"^HK_IMAGE_[A-Z0-9_]+$")
PLATFORM = "linux/amd64"
# Digest pas encore figé : `python bundle_tool.py pin` (poste connecté) le remplace par le vrai.
PENDING = "sha256:a-epingler"


class BundleError(RuntimeError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BundleError(f"JSON illisible: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BundleError(f"Objet JSON attendu: {path}")
    return data


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_child(directory: Path, name: str) -> Path:
    if not name or Path(name).name != name or name in {".", ".."}:
        raise BundleError(f"Nom de fichier non sûr: {name!r}")
    candidate = (directory / name).resolve()
    if candidate.parent != directory.resolve():
        raise BundleError(f"Chemin hors bundle refusé: {name}")
    return candidate


def validate_lock(path: Path = LOCK_PATH, allow_pending: bool = False) -> dict[str, Any]:
    lock = read_json(path)
    if lock.get("format") != "HK2026-OFFLINE-IMAGES/1.1":
        raise BundleError("format images.lock.json attendu: HK2026-OFFLINE-IMAGES/1.1")
    if lock.get("platform") != PLATFORM:
        raise BundleError(f"plateforme attendue: {PLATFORM}")
    images = lock.get("images")
    if not isinstance(images, list) or not images:
        raise BundleError("liste images absente ou vide")
    seen: dict[str, set[str]] = {key: set() for key in ("name", "ref", "archive", "local_ref", "env_var")}
    required = ("name", "ref", "index_digest", "amd64_digest", "archive", "local_ref", "env_var", "license")
    for position, image in enumerate(images, 1):
        if not isinstance(image, dict):
            raise BundleError(f"image {position}: objet attendu")
        missing = [field for field in required if not isinstance(image.get(field), str) or not image[field]]
        if missing:
            raise BundleError(f"image {position}: champs absents: {', '.join(missing)}")
        pending = PENDING in (image["index_digest"], image["amd64_digest"])
        if pending and not allow_pending:
            raise BundleError(
                f"{image['name']}: digest pas encore figé ; sur un poste connecté, lancez "
                "`python bundle_tool.py pin` puis relancez cette commande")
        if not pending and (not DIGEST_RE.fullmatch(image["index_digest"]) or not DIGEST_RE.fullmatch(image["amd64_digest"])):
            raise BundleError(f"{image['name']}: digest SHA-256 invalide")
        safe_child(path.parent.resolve(), image["archive"])
        if not ENV_RE.fullmatch(image["env_var"]):
            raise BundleError(f"{image['name']}: variable d'environnement invalide")
        if "@" in image["local_ref"] or ":" not in image["local_ref"].rsplit("/", 1)[-1]:
            raise BundleError(f"{image['name']}: local_ref doit être un tag local")
        for key in seen:
            if image[key] in seen[key]:
                raise BundleError(f"valeur dupliquée pour {key}: {image[key]}")
            seen[key].add(image[key])
    return lock


def repository_from_ref(ref: str) -> str:
    tail = ref.rsplit("/", 1)[-1]
    if ":" not in tail:
        raise BundleError(f"tag explicite requis: {ref}")
    return ref.rsplit(":", 1)[0]


def validate_source_env(lock: dict[str, Any], path: Path) -> None:
    if not path.is_file():
        return
    actual: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not key or not value or key in actual:
            raise BundleError(f"{path.name} ligne {number}: entrée invalide ou dupliquée")
        actual[key] = value
    expected = {
        f"{image['env_var']}_SOURCE": f"{repository_from_ref(image['ref'])}@{image['index_digest']}"
        for image in lock["images"]
    }
    if actual != expected:
        raise BundleError(f"{path.name} ne correspond pas à images.lock.json")


def run_docker(arguments: list[str], capture: bool = False) -> str:
    if shutil.which("docker") is None:
        raise BundleError("commande docker introuvable")
    command = ["docker", *arguments]
    print("+", " ".join(command))
    result = subprocess.run(command, text=True, capture_output=capture, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip()
        raise BundleError(f"docker a retourné {result.returncode}: {details}")
    return result.stdout if capture else ""


def inspect_image(ref: str) -> dict[str, Any]:
    output = run_docker(["image", "inspect", ref], capture=True)
    try:
        values = json.loads(output)
    except json.JSONDecodeError as exc:
        raise BundleError(f"inspection Docker invalide pour {ref}") from exc
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise BundleError(f"une image unique attendue pour {ref}")
    return values[0]


def resolve_digests(ref: str) -> tuple[str, str]:
    """Lit dans le registre le digest de l'index et celui du manifeste linux/amd64."""
    output = run_docker(["buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"], capture=True)
    try:
        manifest = json.loads(output)
    except json.JSONDecodeError as exc:
        raise BundleError(f"réponse du registre illisible pour {ref}") from exc
    index_digest = manifest.get("digest")
    if not isinstance(index_digest, str) or not DIGEST_RE.fullmatch(index_digest):
        raise BundleError(f"{ref}: digest de l'index introuvable")
    children = manifest.get("manifests")
    if not children:  # image mono-plateforme : le manifeste est lui-même celui d'amd64
        return index_digest, index_digest
    for child in children:
        platform = child.get("platform") or {}
        if platform.get("os") == "linux" and platform.get("architecture") == "amd64" and not platform.get("variant"):
            digest = child.get("digest")
            if isinstance(digest, str) and DIGEST_RE.fullmatch(digest):
                return index_digest, digest
    raise BundleError(f"{ref}: aucun manifeste linux/amd64 dans l'index")


def write_source_env(lock: dict[str, Any], path: Path) -> None:
    lines = [
        "# Références sources figées pour audit et préparation connectée.",
        "# Le poste hors ligne utilise bundle/images.offline.env, généré et vérifié.",
    ]
    lines += [
        f"{image['env_var']}_SOURCE={repository_from_ref(image['ref'])}@{image['index_digest']}"
        for image in lock["images"]
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def pin_lock(repin_all: bool) -> None:
    """Remplace les digests « a-epingler » (ou tous, avec --all) par ceux du registre."""
    lock = validate_lock(allow_pending=True)
    changed = 0
    for image in lock["images"]:
        pending = PENDING in (image["index_digest"], image["amd64_digest"])
        if not (pending or repin_all):
            continue
        index_digest, amd64_digest = resolve_digests(image["ref"])
        if (index_digest, amd64_digest) != (image["index_digest"], image["amd64_digest"]):
            image["index_digest"], image["amd64_digest"] = index_digest, amd64_digest
            changed += 1
        print(f"[{image['name']}] {image['ref']}\n  index {index_digest}\n  amd64 {amd64_digest}")
    if changed:
        lock["verified_on"] = datetime.now(timezone.utc).date().isoformat()
        write_json(LOCK_PATH, lock)
    write_source_env(lock, ROOT / "images.env")
    validate_lock()
    print(f"PASS: {changed} image(s) épinglée(s) ; images.lock.json et images.env à jour")


def ensure_empty_output(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise BundleError(f"dossier de sortie non vide: {output}; utiliser un nouveau dossier")


def checksum_lines(directory: Path, filenames: list[str]) -> list[str]:
    return [f"{sha256_file(safe_child(directory, name))}  {name}" for name in sorted(filenames)]


def prepare_bundle(output: Path) -> None:
    lock = validate_lock()
    validate_source_env(lock, ROOT / "images.env")
    output = output.expanduser().resolve()
    ensure_empty_output(output)
    manifest_images: list[dict[str, Any]] = []
    env_lines = ["# Références locales vérifiées; utiliser avec docker compose --pull never."]

    for image in lock["images"]:
        repository = repository_from_ref(image["ref"])
        source = f"{repository}@{image['index_digest']}"
        print(f"\n[{image['name']}] préparation {source}")
        run_docker(["pull", "--platform", PLATFORM, source])
        run_docker(["tag", source, image["local_ref"]])
        inspected = inspect_image(image["local_ref"])
        os_name = inspected.get("Os")
        architecture = inspected.get("Architecture")
        config_digest = inspected.get("Id")
        if os_name != "linux" or architecture != "amd64":
            raise BundleError(f"{image['name']}: plateforme chargée {os_name}/{architecture}, attendu {PLATFORM}")
        if not isinstance(config_digest, str) or not DIGEST_RE.fullmatch(config_digest):
            raise BundleError(f"{image['name']}: identifiant interne Docker invalide")
        archive = safe_child(output, image["archive"])
        run_docker(["save", "--output", str(archive), image["local_ref"]])
        archive_hash = sha256_file(archive)
        manifest_images.append(
            {
                "name": image["name"],
                "source_ref": image["ref"],
                "source_index_digest": image["index_digest"],
                "expected_amd64_manifest_digest": image["amd64_digest"],
                "local_ref": image["local_ref"],
                "env_var": image["env_var"],
                "archive": image["archive"],
                "archive_sha256": archive_hash,
                "archive_size_bytes": archive.stat().st_size,
                "config_digest": config_digest,
                "os": os_name,
                "architecture": architecture,
            }
        )
        env_lines.append(f"{image['env_var']}={image['local_ref']}")

    shutil.copy2(LOCK_PATH, output / LOCK_PATH.name)
    shutil.copy2(LICENSES_PATH, output / LICENSES_PATH.name)
    (output / "images.offline.env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    manifest = {
        "format": "HK2026-OFFLINE-BUNDLE/1.0",
        "platform": PLATFORM,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "image_count": len(manifest_images),
        "images": manifest_images,
    }
    write_json(output / "bundle-manifest.json", manifest)
    protected = [image["archive"] for image in lock["images"]]
    protected += ["images.lock.json", "IMAGE_LICENSES.txt", "images.offline.env", "bundle-manifest.json"]
    (output / "SHA256SUMS.txt").write_text("\n".join(checksum_lines(output, protected)) + "\n", encoding="ascii")
    print(f"\nPASS: bundle prêt dans {output} ({len(manifest_images)} images)")


def parse_checksums(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except OSError as exc:
        raise BundleError(f"SHA256SUMS.txt illisible: {exc}") from exc
    for number, line in enumerate(lines, 1):
        match = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
        if not match:
            raise BundleError(f"SHA256SUMS.txt ligne {number}: format invalide")
        digest, name = match.groups()
        if name in result:
            raise BundleError(f"SHA256SUMS.txt: doublon {name}")
        result[name] = digest
    return result


def verify_bundle(bundle: Path, load: bool) -> None:
    bundle = bundle.expanduser().resolve()
    if not bundle.is_dir():
        raise BundleError(f"bundle introuvable: {bundle}")
    checksums = parse_checksums(bundle / "SHA256SUMS.txt")
    actual_names = {path.name for path in bundle.iterdir() if path.is_file() and path.name != "SHA256SUMS.txt"}
    if actual_names != set(checksums):
        missing = sorted(set(checksums) - actual_names)
        unexpected = sorted(actual_names - set(checksums))
        raise BundleError(f"contenu du bundle différent; absents={missing}, inattendus={unexpected}")
    for name, expected in checksums.items():
        actual = sha256_file(safe_child(bundle, name))
        if actual != expected:
            raise BundleError(f"empreinte archive invalide: {name}")

    lock = validate_lock(bundle / "images.lock.json")
    manifest = read_json(bundle / "bundle-manifest.json")
    if manifest.get("format") != "HK2026-OFFLINE-BUNDLE/1.0" or manifest.get("platform") != PLATFORM:
        raise BundleError("format ou plateforme du manifeste invalide")
    entries = manifest.get("images")
    if not isinstance(entries, list) or len(entries) != len(lock["images"]):
        raise BundleError("nombre d'images incohérent dans le manifeste")
    if manifest.get("image_count") != len(entries):
        raise BundleError("image_count incohérent dans le manifeste")
    by_name = {entry.get("name"): entry for entry in entries if isinstance(entry, dict)}
    expected_env = ["# Références locales vérifiées; utiliser avec docker compose --pull never."]
    for image in lock["images"]:
        entry = by_name.get(image["name"])
        if not isinstance(entry, dict):
            raise BundleError(f"entrée manifeste absente: {image['name']}")
        comparisons = {
            "source_ref": image["ref"],
            "source_index_digest": image["index_digest"],
            "expected_amd64_manifest_digest": image["amd64_digest"],
            "local_ref": image["local_ref"],
            "env_var": image["env_var"],
            "archive": image["archive"],
        }
        for field, expected in comparisons.items():
            if entry.get(field) != expected:
                raise BundleError(f"{image['name']}: incohérence manifeste {field}")
        archive = safe_child(bundle, image["archive"])
        if entry.get("archive_sha256") != sha256_file(archive) or entry.get("archive_size_bytes") != archive.stat().st_size:
            raise BundleError(f"{image['name']}: hash ou taille d'archive incohérent")
        if entry.get("os") != "linux" or entry.get("architecture") != "amd64":
            raise BundleError(f"{image['name']}: plateforme manifeste invalide")
        if not isinstance(entry.get("config_digest"), str) or not DIGEST_RE.fullmatch(entry["config_digest"]):
            raise BundleError(f"{image['name']}: config_digest invalide")
        expected_env.append(f"{image['env_var']}={image['local_ref']}")
    actual_env = (bundle / "images.offline.env").read_text(encoding="utf-8").splitlines()
    if actual_env != expected_env:
        raise BundleError("images.offline.env ne correspond pas au lock")

    print(f"PASS: {len(checksums)} fichiers du bundle vérifiés")
    if not load:
        return
    for image in lock["images"]:
        entry = by_name[image["name"]]
        run_docker(["load", "--input", str(safe_child(bundle, image["archive"]))])
        inspected = inspect_image(image["local_ref"])
        if inspected.get("Id") != entry["config_digest"]:
            raise BundleError(f"{image['name']}: identifiant chargé différent du manifeste")
        if inspected.get("Os") != "linux" or inspected.get("Architecture") != "amd64":
            raise BundleError(f"{image['name']}: plateforme chargée invalide")
        print(f"PASS: {image['local_ref']} -> {entry['config_digest']}")
    print("PASS: toutes les images sont chargées et utilisables avec --pull never")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate-lock", help="valider images.lock.json sans Docker")
    pin = sub.add_parser("pin", help="poste connecté : figer les digests encore « a-epingler »")
    pin.add_argument("--all", action="store_true", help="revérifier aussi les digests déjà figés")
    prepare = sub.add_parser("prepare", help="créer un nouveau bundle depuis les registres")
    prepare.add_argument("--output", type=Path, default=ROOT / "bundle")
    verify = sub.add_parser("verify", help="vérifier un bundle sans charger les images")
    verify.add_argument("--bundle", type=Path, default=ROOT / "bundle")
    load = sub.add_parser("load", help="vérifier puis charger un bundle")
    load.add_argument("--bundle", type=Path, default=ROOT / "bundle")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "validate-lock":
            lock = validate_lock()
            validate_source_env(lock, ROOT / "images.env")
            print(f"PASS: {len(lock['images'])} images verrouillées pour {lock['platform']}")
        elif args.command == "pin":
            pin_lock(args.all)
        elif args.command == "prepare":
            prepare_bundle(args.output)
        elif args.command == "verify":
            verify_bundle(args.bundle, load=False)
        elif args.command == "load":
            verify_bundle(args.bundle, load=True)
    except BundleError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
