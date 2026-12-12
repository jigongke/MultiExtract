"""Route launches to the first Windows EXE using the same user profile."""

import errno
import json
import msvcrt
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import time


class LaunchInbox:
    def __init__(self, profile):
        self.directory = Path(profile) / 'launch-requests'
        self.directory.mkdir(parents=True, exist_ok=True)
        self.lock = (self.directory / 'instance.lock').open('a+b')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.lock.close()

    def try_primary(self):
        self.lock.seek(0)
        try:
            msvcrt.locking(self.lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            return False
        return True

    def forward(self, paths, quick):
        # The primary only sees complete requests. A closing primary can hand
        # over to this process, which will pick up the same queued request.
        with NamedTemporaryFile(mode='w', encoding='utf-8', prefix='request-',
                                dir=self.directory, delete=False) as pending:
            temporary = Path(pending.name)
            try:
                json.dump([quick, [os.path.abspath(path) for path in paths]], pending)
                pending.close()
                request = temporary.with_suffix('.json')
                temporary.replace(request)
            finally:
                temporary.unlink(missing_ok=True)

        deadline = time.monotonic() + 3
        while request.exists():
            if self.try_primary():
                return request.exists()
            if time.monotonic() >= deadline:
                break
            time.sleep(.05)
        return False

    def receive(self):
        requests = []
        for path in sorted(self.directory.glob('request-*.json')):
            try:
                fresh = path.stat().st_mtime >= time.time() - 60
                payload = path.read_text(encoding='utf-8') if fresh else None
                path.unlink()
                if payload is not None:
                    quick, paths = json.loads(payload)
                    if (isinstance(quick, bool) and isinstance(paths, list)
                            and all(isinstance(item, str) for item in paths)):
                        requests.append((quick, paths))
            except (OSError, ValueError, TypeError):
                continue
        return requests
