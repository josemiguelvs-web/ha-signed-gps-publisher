"""Outbound-only publisher: no inbound server, HA token or restart."""
import base64
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
from urllib.request import HTTPRedirectHandler, Request, build_opener

PREFIX = "knaus-gps-v"
NAMES = ("__init__.py", "manifest.json")
LIMIT = 512 * 1024
API = "https://api.github.com/repos/"


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", value):
        raise ValueError("versión inválida")
    return tuple(map(int, value.split(".")))


def manifest(raw):
    obj = json.loads(raw)
    if not isinstance(obj, dict) or obj.get("domain") != "knaus_routes":
        raise ValueError("integración no permitida")
    return version(obj.get("version"))


def read_bundle(raw, tag, repository):
    if len(raw) > LIMIT:
        raise ValueError("paquete demasiado grande")
    obj = json.loads(raw)
    if (not isinstance(obj, dict) or obj.get("repo") != repository
        or not re.fullmatch(r"[a-f0-9]{40}", str(obj.get("sha")))
        or not isinstance(obj.get("files"), dict) or set(obj["files"]) != set(NAMES)):
        raise ValueError("paquete fuera de alcance")
    v = version(obj.get("version"))
    data = {n: base64.b64decode(obj["files"][n], validate=True) for n in NAMES}
    if tag != PREFIX + obj["version"] or manifest(data["manifest.json"]) != v:
        raise ValueError("versiones no coinciden")
    compile(data["__init__.py"], "__init__.py", "exec")
    return v, data


def verify(raw, signature, public_key):
    if len(signature) != 64 or not public_key.startswith("-----BEGIN PUBLIC KEY-----"):
        raise ValueError("firma o clave inválida")
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "key").write_text(public_key)
        (t / "payload").write_bytes(raw)
        (t / "signature").write_bytes(signature)
        p = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-rawin",
                            "-inkey", str(t/"key"), "-in", str(t/"payload"),
                            "-sigfile", str(t/"signature")],
                           capture_output=True, timeout=10)
        if p.returncode:
            raise ValueError("firma no válida")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def api_get(repository, path, token, *, asset=False):
    from urllib.error import HTTPError
    from urllib.parse import urlsplit
    headers = {"Authorization": "Bearer " + token,
               "Accept": "application/octet-stream" if asset else "application/vnd.github+json"}
    opener = build_opener(NoRedirect())
    try:
        response = opener.open(Request(API + repository + path, headers=headers), timeout=15)
    except HTTPError as e:
        if not asset or e.code != 302:
            raise
        location = e.headers.get("Location", "")
        dest = urlsplit(location)
        if (dest.scheme != "https" or dest.netloc not in
            {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}):
            raise ValueError("destino de descarga no permitido") from None
        response = opener.open(Request(location), timeout=15)  # sin token
    with response:
        payload = response.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("respuesta demasiado grande")
    return payload


def choose(releases, installed):
    candidates = []
    for entry in releases:
        tag = entry.get("tag_name", "")
        if not isinstance(tag, str) or not tag.startswith(PREFIX) or entry.get("draft") or entry.get("prerelease"):
            continue
        try:
            v = version(tag[len(PREFIX):])
        except ValueError:
            continue
        if v > installed:
            candidates.append((v, tag, entry))
    if not candidates:
        return None
    _, tag, entry = max(candidates, key=lambda x: x[0])
    assets = {}
    for name in ("knaus-gps.json", "knaus-gps.sig"):
        hits = [a for a in entry["assets"] if a.get("name") == name and a.get("state") == "uploaded"]
        if len(hits) != 1 or type(hits[0].get("id")) is not int or hits[0]["id"] < 1:
            raise ValueError("falta un archivo de la publicación")
        assets[name] = hits[0]["id"]
    return tag, assets


def checked_directory(root):
    root = root.resolve(strict=True)
    parent = root / "custom_components"
    dest = parent / "knaus_routes"
    if parent.is_symlink() or dest.is_symlink() or not dest.is_dir():
        raise ValueError("ruta de integración no válida")
    for p in dest.rglob("*"):
        mode = p.lstat().st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise ValueError("tipo de archivo no permitido")
    for name in NAMES:
        if not (dest / name).is_file():
            raise ValueError("instalación incompleta")
    return dest


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exchange(a, b):
    # Intercambio atómico Linux: no hay intervalo con la carpeta a medias.
    func = ctypes.CDLL(None, use_errno=True).renameat2
    func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    func.restype = ctypes.c_int
    if func(-100, os.fsencode(a), -100, os.fsencode(b), 2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def apply(root, backups, raw, signature, key, tag, repository, write=False):
    verify(raw, signature, key)
    v, data = read_bundle(raw, tag, repository)
    dest = checked_directory(root)
    current = manifest((dest / "manifest.json").read_bytes())
    if v <= current:
        return "versión ya instalada o anterior; sin cambios"
    if not write:
        return f"{tag}: firma y contenido válidos; simulación sin cambios"
    # La copia y el staging excluyen toda la configuración ajena a la integración.
    with tempfile.TemporaryDirectory(prefix=".knaus-gps-", dir=dest.parent) as tmp:
        stage = Path(tmp) / "candidate"
        shutil.copytree(dest, stage, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        for name, body in data.items():
            with (stage / name).open("wb") as file:
                file.write(body)
                file.flush()
                os.fsync(file.fileno())
        sync_dir(stage)
        sync_dir(stage.parent)
        # No se sobrescribe una copia previa, incluso si se reintenta una instalación.
        backups.mkdir(parents=True, exist_ok=True)
        suffix = hashlib.sha256(raw).hexdigest()[:12]
        with tempfile.TemporaryDirectory(prefix=".backup-gps-", dir=backups) as backup_tmp:
            snapshot = Path(backup_tmp) / "previous"
            shutil.copytree(dest, snapshot, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
            for entry in snapshot.rglob("*"):
                if entry.is_file():
                    with entry.open("rb") as f:
                        os.fsync(f.fileno())
            for directory in sorted([p for p in snapshot.rglob("*") if p.is_dir()], key=lambda p: len(p.parts), reverse=True):
                sync_dir(directory)
            sync_dir(snapshot)
            final = backups / (".".join(map(str, current)) + "-" + suffix + "-" + Path(backup_tmp).name)
            os.rename(snapshot, final)
            sync_dir(backups)
        exchange(dest, stage)
        try:
            sync_dir(dest.parent)
            sync_dir(stage.parent)
        except OSError:
            # La copia privada se conserva aun si el almacenamiento falla.
            exchange(dest, stage)
            raise
    return f"{tag}: archivos preparados; reinicio manual pendiente"


def poll(config):
    repository = config["repository"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository) or repository.rsplit("/", 1)[1] in (".", ".."):
        raise ValueError("repositorio no válido")
    token = config["github_token"]
    public_key = config["public_key"].replace("\\n", "\n")
    root = Path("/ha-config")
    installed = manifest((checked_directory(root) / "manifest.json").read_bytes())
    selected = choose(json.loads(api_get(repository, "/releases?per_page=30", token)), installed)
    if selected is None:
        return "sin versión nueva"
    tag, assets = selected
    raw, signature = [api_get(repository, f"/releases/assets/{assets[n]}", token, asset=True)
                      for n in ("knaus-gps.json", "knaus-gps.sig")]
    return apply(root, Path("/data/gps-backups"), raw, signature, public_key, tag, repository, config["apply"] is True)


def run():
    config = json.loads(Path("/data/options.json").read_text())
    if not config.get("github_token") or not config.get("public_key"):
        raise SystemExit("Faltan las credenciales de lectura y la clave pública.")
    last = None
    with Path("/data/gps-publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            try:
                status = poll(config)
            except Exception as e:
                # No registrar URLs de descarga, claves, contenidos ni coordenadas.
                status = "Publicación no aplicada: " + type(e).__name__
            if status != last:
                print(status, flush=True)
                last = status
            time.sleep(300)


if __name__ == "__main__":
    run()
