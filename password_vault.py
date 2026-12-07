"""Shared password history and layer presets, with DPAPI storage on Windows."""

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
else:
    import fcntl

MAX_ENTRIES = 50


class DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


if os.name == "nt":
    _PBlob = ctypes.POINTER(DataBlob)
    _CRYPT_PROTECT = ctypes.windll.crypt32.CryptProtectData
    _CRYPT_PROTECT.argtypes = (
        _PBlob, wintypes.LPCWSTR, _PBlob, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, _PBlob
    )
    _CRYPT_PROTECT.restype = wintypes.BOOL
    _CRYPT_UNPROTECT = ctypes.windll.crypt32.CryptUnprotectData
    _CRYPT_UNPROTECT.argtypes = (
        _PBlob, ctypes.POINTER(wintypes.LPWSTR), _PBlob, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, _PBlob
    )
    _CRYPT_UNPROTECT.restype = wintypes.BOOL
    _LOCAL_FREE = ctypes.windll.kernel32.LocalFree
    _LOCAL_FREE.argtypes = (wintypes.HLOCAL,)
    _LOCAL_FREE.restype = wintypes.HLOCAL


def _dpapi(data, protect):
    if os.name != "nt":
        raise OSError("Windows DPAPI is unavailable")
    buffer = ctypes.create_string_buffer(data)
    source = DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = DataBlob()
    operation = _CRYPT_PROTECT if protect else _CRYPT_UNPROTECT
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows DPAPI could not process the vault")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        _LOCAL_FREE(result.data)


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


def _preset_formats(presets):
    return {count: [(mode, extension) for _, mode, extension in profile]
            for count, profile in presets.items()}


def _trim_history(state):
    entries = state["entries"]
    excess = len(entries) - MAX_ENTRIES
    if excess <= 0:
        return False
    referenced = set(state["legacy_defaults"].values())
    referenced.update(key for profile in state["presets"].values() for key, _, _ in profile)
    evicted = [key for key in entries if key not in referenced][:excess]
    for key in evicted:
        del entries[key]
    return bool(evicted)


class PasswordKeeper:
    def __init__(self, layer_limit):
        self.dir = Path(os.environ.get("APPDATA") or Path.home()) / "MultiExtract"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._persistent_passwords = os.name == "nt"
        self.file = self.dir / ("password_vault.json" if self._persistent_passwords else "layer_presets.json")
        self._legacy_file = self.dir / "passwords.json"
        self._layer_limit = layer_limit
        self._lock = RLock()
        self._state = {"entries": {}, "presets": {}, "legacy_defaults": {}}
        self._saved_presets = set()
        if self.file.exists() or self._legacy_file.exists() or any(self.dir.glob("layer_passwords_*.dpapi")):
            self._update()

    def _read(self):
        if not self._persistent_passwords:
            return self._read_portable_presets()
        try:
            document = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"entries": {}, "presets": {}, "legacy_defaults": {}}
        encrypted = document.get("vault") if isinstance(document, dict) else None
        if not isinstance(encrypted, str) or not encrypted.startswith("dpapi:"):
            raise ValueError("Unsupported password vault")
        return self._decode_state(encrypted)

    def _read_portable_presets(self):
        try:
            document = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            document = {"presets": {}}
        formats = document.get("presets") if isinstance(document, dict) else None
        if not isinstance(formats, dict):
            raise ValueError("Invalid layer presets")
        session_presets = self._state["presets"]
        session_formats = _preset_formats(session_presets)
        presets = {}
        for count, layers in formats.items():
            if not isinstance(layers, list) or any(
                not isinstance(layer, list) or len(layer) != 2
                or not all(isinstance(value, str) for value in layer) for layer in layers
            ):
                raise ValueError("Invalid layer preset")
            layers = [tuple(layer) for layer in layers]
            if layers == session_formats.get(count):
                presets[count] = session_presets[count]
            else:
                presets[count] = [(None, mode, extension) for mode, extension in layers]
        return {"entries": self._state["entries"].copy(), "presets": presets,
                "legacy_defaults": self._state["legacy_defaults"].copy()}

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
            if not isinstance(buckets, dict):
                return {}
        except (OSError, ValueError):
            return {}
        complete = True
        decoded = {}
        for layer, values in buckets.items():
            if not isinstance(values, list):
                complete = False
                continue
            passwords = []
            for value in values:
                if not isinstance(value, str):
                    complete = False
                    continue
                try:
                    password = _legacy_password(value)
                except (OSError, ValueError):
                    complete = False
                    continue
                if password:
                    passwords.append(password)
            decoded[layer] = passwords
        ordered = dict.fromkeys(password for values in decoded.values() for password in values)
        for password in reversed(ordered):
            _entry(state, password)
        for layer, values in decoded.items():
            if values:
                state["legacy_defaults"].setdefault(layer, _entry(state, values[0]))
        return {self._legacy_file: original} if complete else {}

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
        if self._persistent_passwords:
            payload = (json.dumps(state, ensure_ascii=False) + "\0").encode("utf-16-le")
            encrypted = "dpapi:" + base64.b64encode(_dpapi(payload, protect=True)).decode("ascii")
            document = {"vault": encrypted}
        else:
            document = {"presets": _preset_formats(state["presets"])}
        with NamedTemporaryFile(dir=self.dir, delete=False, mode="w", encoding="utf-8") as pending:
            temp_path = Path(pending.name)
            try:
                json.dump(document, pending)
                pending.flush()
                os.fsync(pending.fileno())
                pending.close()
                temp_path.replace(self.file)
            finally:
                pending.close()
                temp_path.unlink(missing_ok=True)

    def _update(self, change=None, *, forget_legacy=False):
        with self._lock:
            applied = False
            try:
                # Reload under the lock to merge saves from other running instances.
                with (self.dir / "passwords.lock").open("a+b") as lock:
                    if self._persistent_passwords:
                        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                    else:
                        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                    state = self._read()
                    history_size = (len(state["entries"]), len(state["legacy_defaults"]))
                    migrated = self._migrate_history(state)
                    if self._persistent_passwords:
                        migrated.update(self._migrate_presets(state))
                        history_changed = history_size != (len(state["entries"]), len(state["legacy_defaults"]))
                    else:
                        # Legacy credentials remain in their source file on this platform.
                        migrated.clear()
                        previous_formats = _preset_formats(state["presets"])
                    changed = change(state) if change else False
                    trimmed = _trim_history(state)
                    if self._persistent_passwords:
                        needs_write = migrated or history_changed or changed or trimmed
                    else:
                        needs_write = previous_formats != _preset_formats(state["presets"])
                    if not forget_legacy:
                        applied = True
                        self._state = state
                    if needs_write or forget_legacy:
                        self._persist(state)
                    if forget_legacy:
                        self._legacy_file.unlink(missing_ok=True)
                        for count in range(1, self._layer_limit + 1):
                            (self.dir / f"layer_passwords_{count}.dpapi").unlink(missing_ok=True)
                        self._state = state
                    self._saved_presets = set(state["presets"])
                    for path, original in migrated.items():
                        try:
                            if path.read_text(encoding="utf-8") == original:
                                path.unlink()
                        except OSError:
                            pass
                return True
            except (OSError, ValueError):
                if change and not applied and not forget_legacy:
                    change(self._state)
                    _trim_history(self._state)
                return False

    def choices(self):
        with self._lock:
            return list(reversed(self._state["entries"].values()))

    def entry_count(self):
        with self._lock:
            return len(self._state["entries"])

    def clear_history(self):
        def change(state):
            state["entries"].clear()
            state["legacy_defaults"].clear()
            state["presets"] = {
                count: [(None, mode, extension) for _, mode, extension in profile]
                for count, profile in state["presets"].items()
            }
            return True

        return self._update(change, forget_legacy=True)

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

