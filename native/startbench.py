"""Measure launch to first visible window on a private test desktop, using clean profiles."""
import ctypes as c
import sqlite3
import os, sys, tempfile, time, statistics
from pathlib import Path
repo=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(repo.parent))
os.environ['MULTIEXTRACT_ACCEPTANCE_CHECKOUT']=repo.name
from accept_multiextract import TestDesktop,wait_exit

program='MultiExtract-4.0.1-x64.exe'
apps={'before':repo/'dist/Baseline'/program,'after':repo.parent.parent/'outputs/v4.0.1'/program,
      'portable':repo/'dist/Native/MultiExtract.exe'}
times={key:[] for key in apps}
desktop=TestDesktop()
try:
    for _ in range(5):
        for key,exe in apps.items():
            with tempfile.TemporaryDirectory(dir=repo/'dist') as tmp:
                if '--history' in sys.argv:
                    profile=Path(tmp)/'MultiExtractNative'
                    profile.mkdir()
                    db=sqlite3.connect(profile/'task_history.sqlite3')
                    db.execute("CREATE TABLE tasks(archive_key TEXT PRIMARY KEY,source TEXT NOT NULL,recorded_at INTEGER NOT NULL,result TEXT)")
                    db.executemany("INSERT INTO tasks VALUES(?,?,?,?)",
                                   ((str(i),f'C:/sample/archive-{i}.7z',i,'{"ok":1,"total":1}') for i in range(10000)))
                    db.commit()
                    db.close()
                start=time.perf_counter()
                with desktop.launch([exe],Path(tmp),{**os.environ,'APPDATA':tmp}) as info:
                    while time.perf_counter()-start < 15:
                        hwnd=next((h for h in desktop._windows(desktop.enum_windows,desktop.handle)
                                   if c.windll.user32.IsWindowVisible(c.c_void_p(h)) and desktop.text(h).startswith('破壳解压   ·')),None)
                        if hwnd: break
                        time.sleep(0.002)
                    else: raise TimeoutError(key)
                    times[key].append(round((time.perf_counter()-start)*1000))
                    desktop.post(hwnd,0x10,0,0)
                    wait_exit(desktop,info)
finally:
    desktop.shutdown()
for key,ms in times.items():print(key,ms,statistics.median(ms))
