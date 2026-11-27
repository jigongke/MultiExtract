"""Shared Windows password vault and layer presets that reference its entries."""

import base64
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock
from uuid import uuid4

if os.name == "nt":
    import msvcrt


class DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    if os.name != "nt":
        raise OSError("Windows DPAPI is unavailable")
    buffer = ctypes.create_string_buffer(data)
    source = DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = DataBlob()
    operation = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows DPAPI could not process the vault")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.windll.kernel32.LocalFree(result.data)


def _unprotect(value):
    data = base64.b64decode(value.removeprefix("dpapi:"), validate=True)
    return _dpapi(data, protect=False).decode("utf-16-le").removesuffix("\0")


def _legacy_password(value):
    if value.startswith("dpapi:"):
        return _unprotect(value)
    if value.startswith("b64:"):
        return base64.b64decode(value[4:], validate=True).decode("utf-8")
    return value


def _entry(state, password):
    if not password:
        return None
    for key, value in state["entries"].items():
        if value == password:
            return key
    key = uuid4().hex
    state["entries"][key] = password
    return key


def _preset(state, layers):
    return [(_entry(state, password), mode, extension) for password, mode, extension in layers]


class PasswordKeeper:
    def __init__(self, layer_limit):
        self.dir = Path(os.environ.get("APPDATA") or Path.home()) / "MultiExtract"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.file = self.dir / "password_vault.json"
        self._legacy_file = self.dir / "passwords.json"
        self._layer_limit = layer_limit
        self._lock = RLock()
        self._state = {"entries": {}, "presets": {}, "legacy_defaults": {}}
        self._saved_presets = set()
        if self.file.exists() or self._legacy_file.exists() or any(self.dir.glob("layer_passwords_*.dpapi")):
            self._update()

    def _read(self):
        try:
            document = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"entries": {}, "presets": {}, "legacy_defaults": {}}
        encrypted = document.get("vault") if isinstance(document, dict) else None
        if not isinstance(encrypted, str) or not encrypted.startswith("dpapi:"):
            raise ValueError("Unsupported password vault")
        return self._decode_state(encrypted)

    @staticmethod
    def _decode_state(encrypted):
        state = json.loads(_unprotect(encrypted))
        if not isinstance(state, dict) or any(
            not isinstance(state.get(key), dict) for key in ("entries", "presets", "legacy_defaults")
        ):
            raise ValueError("Invalid password vault")
        return state

    def _migrate_history(self, state):
        try:
            original = self._legacy_file.read_text(encoding="utf-8")
            buckets = json.loads(original)
            if isinstance(buckets, dict) and "vault" in buckets:
                encrypted = buckets["vault"]
                if not isinstance(encrypted, str) or not encrypted.startswith("dpapi:"):
                    return {}
                old_state = self._decode_state(encrypted)
                ids = {key: _entry(state, password) for key, password in old_state["entries"].items()}
                for count, preset in old_state["presets"].items():
                    state["presets"].setdefault(
                        count, [(ids.get(key), mode, extension) for key, mode, extension in preset])
                for layer, key in old_state["legacy_defaults"].items():
                    state["legacy_defaults"].setdefault(layer, ids.get(key))
                return {self._legacy_file: original}
            if isinstance(buckets, list):
                buckets = {"1": buckets}
            if not isinstance(buckets, dict) or any(not isinstance(bucket, list) for bucket in buckets.values()):
                return {}
            buckets = {layer: [_legacy_password(value) for value in values if isinstance(value, str)]
                       for layer, values in buckets.items()}
        except (OSError, ValueError):
            return {}
        ordered = dict.fromkeys(password for values in buckets.values() for password in values if password)
        for password in reversed(ordered):
            _entry(state, password)
        for layer, values in buckets.items():
            if values:
                state["legacy_defaults"].setdefault(layer, _entry(state, values[0]))
        return {self._legacy_file: original}

    def _migrate_presets(self, state):
        migrated = {}
        for count in range(1, self._layer_limit + 1):
            path = self.dir / f"layer_passwords_{count}.dpapi"
            try:
                encrypted = path.read_text(encoding="utf-8")
                if not encrypted.startswith("dpapi:"):
                    continue
                passwords = json.loads(_unprotect(encrypted))
                if not isinstance(passwords, list) or len(passwords) != count or not all(
                    isinstance(password, str) for password in passwords
                ):
                    continue
            except (OSError, ValueError):
                continue
            preset = _preset(state, [(password, "auto", "zip") for password in passwords])
            state["presets"].setdefault(str(count), preset)
            migrated[path] = encrypted
        return migrated

    def _persist(self, state):
        payload = (json.dumps(state, ensure_ascii=False) + "\0").encode("utf-16-le")
        encrypted = "dpapi:" + base64.b64encode(_dpapi(payload, protect=True)).decode("ascii")
        with NamedTemporaryFile(dir=self.dir, delete=False, mode="w", encoding="utf-8") as pending:
            temp_path = Path(pending.name)
            try:
                json.dump({"vault": encrypted}, pending)
                pending.flush()
                os.fsync(pending.fileno())
                pending.close()
                temp_path.replace(self.file)
            finally:
                pending.close()
                temp_path.unlink(missing_ok=True)

    def _update(self, change=None):
        with self._lock:
            try:
                # The lock carries no passwords. Reload under the lock to merge
                # saves from other running instances before replacing the vault.
                with (self.dir / "passwords.lock").open("a+b") as lock:
                    if os.name == "nt":
                        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                    state = self._read()
                    migrated = self._migrate_history(state)
                    migrated.update(self._migrate_presets(state))
                    changed = change(state) if change else False
                    self._state = state
                    if migrated or changed:
                        self._persist(state)
                    self._saved_presets = set(state["presets"])
                    for path, original in migrated.items():
                        try:
                            if path.read_text(encoding="utf-8") == original:
                                path.unlink()
                        except OSError:
                            pass
                return True
            except (OSError, ValueError):
                if change:
                    change(self._state)
                return False

    def choices(self):
        with self._lock:
            return list(reversed(self._state["entries"].values()))

    def default_for(self, layer):
        with self._lock:
            key = self._state["legacy_defaults"].get(str(layer))
            return self._state["entries"].get(key, "")

    def layer_profile(self, count):
        with self._lock:
            preset = self._state["presets"].get(str(count))
            if preset is None:
                return None
            entries = self._state["entries"]
            return [(entries.get(key, ""), mode, extension) for key, mode, extension in preset]

    def has_saved_preset(self, count):
        with self._lock:
            return str(count) in self._saved_presets

    def save_layer_profile(self, count, layers):
        def change(state):
            state["presets"][str(count)] = _preset(state, layers)
            return True
        return self._update(change)

    def record_success(self, password):
        if not password:
            return

        def change(state):
            entries = state["entries"]
            previous = next(reversed(entries), None)
            key = _entry(state, password)
            if key == previous:
                return False
            entries[key] = entries.pop(key)
            return True

        self._update(change)

    def candidates_for(self, typed):
        return [typed or None, *(password for password in self.choices() if password != typed)]

