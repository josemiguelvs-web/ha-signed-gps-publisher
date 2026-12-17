"""Outbound-only publisher: no inbound server, HA token or restart."""
import base64
from contextlib import ExitStack, contextmanager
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
from uuid import uuid4
from urllib.request import HTTPRedirectHandler, Request, build_opener

PREFIX = "knaus-gps-v"
NAMES = ("__init__.py", "manifest.json")
WEB_VERSIONS = {
    # Install the dependency before the module that imports it.
    (0, 4, 0): ("knaus-phone-wizard-v040.js", "knaus-gps-routes-v040.js"),
}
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
        or not isinstance(obj.get("files"), dict)):
        raise ValueError("paquete fuera de alcance")
    v = version(obj.get("version"))
    if v >= (0, 4, 0) and v not in WEB_VERSIONS:
        raise ValueError("versión del paquete web no admitida")
    web_files = WEB_VERSIONS.get(v, ())
    names = NAMES + web_files
    if set(obj["files"]) != set(names):
        raise ValueError("archivos no permitidos o incompletos")
    data = {n: base64.b64decode(obj["files"][n], validate=True) for n in names}
    for name in web_files:
        content = data[name].decode("utf-8")
        if not content.strip() or "\x00" in content:
            raise ValueError("recurso web vacío o no válido")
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



class AssetConflict(ValueError):
    """The selected web path cannot safely accept an asset."""


def asset_present(directory_fd, name, body):
    """Check a fixed existing asset without following links or opening pipes."""
    try:
        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_size != len(body):
        raise AssetConflict("recurso distinto o no regular")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except OSError as exc:
        raise AssetConflict("no se pudo leer el recurso sin seguir enlaces") from exc
    with os.fdopen(fd, "rb") as file:
        opened = os.fstat(file.fileno())
        if not stat.S_ISREG(opened.st_mode) or file.read(len(body) + 1) != body:
            raise AssetConflict("recurso existente distinto")
    return True


def open_www(www):
    try:
        return os.open(www, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise
    except NotADirectoryError as exc:
        raise AssetConflict("la carpeta www no es un directorio normal") from exc


def unlink_asset_if_owned(directory_fd, name, identity):
    try:
        entry = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (entry.st_dev, entry.st_ino) == identity:
            os.unlink(name, dir_fd=directory_fd)
    except FileNotFoundError:
        pass


def rmdir_if_empty(www, identity):
    try:
        entry = www.lstat()
        if (entry.st_dev, entry.st_ino) == identity:
            www.rmdir()
    except OSError:
        # Never remove a non-empty or replaced directory as part of rollback.
        pass


def add_asset(directory_fd, name, body, cleanup):
    if asset_present(directory_fd, name, body):
        return
    temp = ".knaus-gps-asset-" + uuid4().hex
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o644, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(body)
            file.flush()
            os.fchmod(file.fileno(), 0o644)
            os.fsync(file.fileno())
            info = os.fstat(file.fileno())
            identity = (info.st_dev, info.st_ino)
        try:
            os.link(temp, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                    follow_symlinks=False)
        except FileExistsError:
            if not asset_present(directory_fd, name, body):
                raise AssetConflict("el recurso cambió durante la preparación") from None
        else:
            cleanup.callback(unlink_asset_if_owned, directory_fd, name, identity)
    finally:
        os.unlink(temp, dir_fd=directory_fd)


@contextmanager
def prepare_assets(root, web, write):
    """Verify or stage only allowlisted, immutable files; never edit Lovelace."""
    if not web:
        yield
        return
    www = root / "www"
    with ExitStack() as root_cleanup:
        try:
            directory_fd = open_www(www)
        except FileNotFoundError:
            if not write:
                yield
                return
            try:
                www.mkdir(mode=0o755)
            except FileExistsError:
                pass
            else:
                created = www.lstat()
                root_cleanup.callback(rmdir_if_empty, www, (created.st_dev, created.st_ino))
                sync_dir(root)
            directory_fd = open_www(www)
        try:
            for name, body in web.items():
                asset_present(directory_fd, name, body)
            with ExitStack() as owned:
                if write:
                    for name, body in web.items():
                        add_asset(directory_fd, name, body, owned)
                    os.fsync(directory_fd)
                yield
                owned.pop_all()
                root_cleanup.pop_all()
        finally:
            os.close(directory_fd)

def apply(root, backups, raw, signature, key, tag, repository, write=False):
    verify(raw, signature, key)
    v, data = read_bundle(raw, tag, repository)
    dest = checked_directory(root)
    current = manifest((dest / "manifest.json").read_bytes())
    if v <= current:
        return "versión ya instalada o anterior; sin cambios"
    web = {name: data[name] for name in WEB_VERSIONS.get(v, ())}
    with prepare_assets(root.resolve(strict=True), web, write):
        if not write:
            return f"{tag}: firma y contenido válidos; simulación sin cambios"
        install_component(dest, backups, raw, data, current)
    return f"{tag}: archivos preparados; reinicio manual pendiente"


def install_component(dest, backups, raw, data, current):
    # La copia y el staging excluyen toda la configuración ajena a la integración.
    with tempfile.TemporaryDirectory(prefix=".knaus-gps-", dir=dest.parent) as tmp:
        stage = Path(tmp) / "candidate"
        shutil.copytree(dest, stage, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        for name in NAMES:
            with (stage / name).open("wb") as file:
                file.write(data[name])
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


class Diagnostic(RuntimeError):
    """Fixed, safe operator message; never include original exception text."""


def stage(name, action):
    from urllib.error import HTTPError, URLError
    try:
        return action()
    except HTTPError as e:
        if e.code == 401:
            detail = "credencial no válida o caducada (HTTP 401)"
        elif e.code == 403:
            detail = "GitHub deniega el acceso o limita peticiones (HTTP 403)"
        elif e.code == 404:
            detail = "recurso no visible; comprueba el repositorio y Contents: Read-only (HTTP 404)"
        else:
            detail = f"GitHub respondió HTTP {e.code}"
    except (TimeoutError, URLError):
        detail = "no se pudo conectar por HTTPS"
    except FileNotFoundError:
        detail = "ruta o archivo no encontrado"
    except PermissionError:
        detail = "sin permiso para leer o escribir la ruta"
    except AssetConflict:
        detail = "conflicto en www; no se ha sobrescrito ningún recurso"
    except (ValueError, KeyError, TypeError, SyntaxError):
        detail = "datos o formato no válidos"
    except OSError:
        detail = "error de lectura o escritura"
    except Exception:
        detail = "error interno"
    raise Diagnostic(f"{name}: {detail}") from None


def poll(config):
    repository = config.get("repository")
    if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository) or repository.rsplit("/", 1)[1] in (".", ".."):
        raise Diagnostic("Configuración: repository debe tener formato propietario/repositorio, sin espacios")
    token = config.get("github_token")
    if not isinstance(token, str) or not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise Diagnostic("Configuración: github_token vacío o con espacios o saltos de línea")
    raw_key = config.get("public_key")
    if not isinstance(raw_key, str) or not raw_key.strip():
        raise Diagnostic("Configuración: public_key vacío")
    public_key = raw_key.replace(chr(92) + "n", chr(10))
    root = Path("/ha-config")
    dest = stage("Configuración de Home Assistant (custom_components/knaus_routes)", lambda: checked_directory(root))
    installed = stage("Manifest del registrador instalado", lambda: manifest((dest / "manifest.json").read_bytes()))
    releases = stage("Lectura de versiones en GitHub",
                     lambda: json.loads(api_get(repository, "/releases?per_page=30", token)))
    selected = stage("Selección del paquete GPS", lambda: choose(releases, installed))
    if selected is None:
        return "GitHub accesible; sin versión nueva"
    tag, assets = selected
    raw, signature = stage("Descarga del paquete y su firma",
                           lambda: [api_get(repository, f"/releases/assets/{assets[n]}", token, asset=True)
                                    for n in ("knaus-gps.json", "knaus-gps.sig")])
    return stage("Verificación y preparación GPS",
                 lambda: apply(root, Path("/data/gps-backups"), raw, signature,
                               public_key, tag, repository, config["apply"] is True))

def run():
    config = json.loads(Path("/data/options.json").read_text())
    print("Signed GPS Publisher 0.1.2; " + ("escritura habilitada" if config.get("apply") is True
                                                else "modo simulación"), flush=True)
    last = None
    with Path("/data/gps-publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            try:
                status = poll(config)
            except Diagnostic as e:
                status = "Publicación no aplicada. " + str(e)
            except Exception:
                # No registrar URLs de descarga, claves, contenidos ni coordenadas.
                status = "Publicación no aplicada. Error interno."
            if status != last:
                print(status, flush=True)
                last = status
            time.sleep(300)


if __name__ == "__main__":
    run()
