"""Store MultiPack configurations with Windows user-scoped encryption."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from multipack_core import FORMATS, MODES, Layer, normalize_output_stem
from password_vault import _dpapi


DEFAULT_LAYERS = ('7z', 'mp4', 'mp4', 'enc', 'zip')


@dataclass(frozen=True)
class PackState:
    count: int
    layers: tuple[Layer, ...]
    sources: tuple[Path, ...]
    destination: Path | None
    draft_stem: str | None = None
    mode: str = 'auto'


def last_state_path():
    directory = os.environ.get('LOCALAPPDATA') or Path.home()
    return Path(directory) / 'MultiPack' / 'last-state.multipack'


def _read_path(value):
    if value is None:
        return None
    if not isinstance(value, str) or '\0' in value or not Path(value).is_absolute():
        raise ValueError('Invalid configuration path')
    return Path(value)


def load_state(path):
    document = json.loads(_dpapi(path.read_bytes(), protect=False))
    if not isinstance(document, dict) or document.get('version') != 1:
        raise ValueError('Unsupported configuration version')
    count = document.get('count')
    rows = document.get('layers')
    sources = document.get('sources')
    draft = document.get('draft_stem')
    mode = document.get('mode', 'auto')
    if not isinstance(mode, str) or mode not in MODES:
        raise ValueError('Invalid compression mode')
    if (type(count) is not int or not 1 <= count <= len(DEFAULT_LAYERS)
            or not isinstance(rows, list) or len(rows) != len(DEFAULT_LAYERS)
            or not isinstance(sources, list) or not all(isinstance(source, str) for source in sources)
            or (draft is not None and not isinstance(draft, str))):
        raise ValueError('Invalid configuration')
    layers = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Invalid configuration layer')
        kind, password = row.get('kind'), row.get('password', '')
        if not isinstance(kind, str) or kind not in FORMATS or not isinstance(password, str):
            raise ValueError('Invalid configuration layer')
        layers.append(Layer(kind, password, _read_path(row.get('carrier'))))
    return PackState(count, tuple(layers), tuple(_read_path(source) for source in sources),
                     _read_path(document.get('destination')),
                     normalize_output_stem(draft) if draft is not None else None, mode)


def _path_text(path):
    return str(path.absolute()) if path is not None else None


def save_state(path, state):
    rows = []
    for layer in state.layers:
        row = {'kind': layer.kind, 'carrier': _path_text(layer.carrier)}
        if layer.password:
            row['password'] = layer.password
        rows.append(row)
    # Keep the flag for older MultiPack builds that use it when reading an archive.
    document = {'version': 1, 'count': state.count, 'layers': rows,
                'sources': [_path_text(source) for source in state.sources],
                'destination': _path_text(state.destination), 'remember_passwords': True,
                'draft_stem': state.draft_stem, 'mode': state.mode}
    data = _dpapi(json.dumps(document).encode('utf-8'), protect=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as pending:
        temporary = Path(pending.name)
        try:
            pending.write(data)
            pending.flush()
            os.fsync(pending.fileno())
            pending.close()
            temporary.replace(path)
        finally:
            pending.close()
            temporary.unlink(missing_ok=True)
