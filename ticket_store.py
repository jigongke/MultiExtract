"""Ticket state stored alongside the original feedback records."""

from contextlib import closing
from datetime import datetime, timezone
import re
from secrets import token_hex
import sqlite3
from uuid import UUID


STATES = {
    'open': '待处理',
    'in_progress': '处理中',
    'resolved': '已解决',
    'closed': '已关闭',
}
PAGE_SIZE = 30


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _ticket_code():
    value = token_hex(12).upper()
    return 'ME-' + '-'.join(value[i:i + 6] for i in range(0, len(value), 6))


class TicketStore:
    def __init__(self, connect):
        self.connect = connect

    def migrate(self):
        with closing(self.connect()) as db, db:
            db.execute('''CREATE TABLE IF NOT EXISTS tickets (
                number INTEGER PRIMARY KEY,
                feedback_id TEXT NOT NULL UNIQUE REFERENCES feedback(id),
                code TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL DEFAULT 'open'
                    CHECK (state IN ('open', 'in_progress', 'resolved', 'closed')),
                updated TEXT NOT NULL,
                reply TEXT NOT NULL DEFAULT '',
                public_title TEXT NOT NULL DEFAULT '',
                public_summary TEXT NOT NULL DEFAULT '',
                published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1))
            )''')
            db.execute('''CREATE TABLE IF NOT EXISTS feedback_logs (
                feedback_id TEXT PRIMARY KEY REFERENCES feedback(id), content TEXT NOT NULL
            )''')
            missing = db.execute('''SELECT feedback.id, feedback.received FROM feedback
                                    LEFT JOIN tickets ON feedback.id=tickets.feedback_id
                                    WHERE tickets.number IS NULL ORDER BY feedback.received, feedback.id''').fetchall()
            db.executemany('''INSERT INTO tickets(feedback_id, code, updated) VALUES (?, ?, ?)
                              ON CONFLICT(feedback_id) DO NOTHING''',
                           ((report_id, _ticket_code(), received) for report_id, received in missing))

    def submit(self, report_id, version, description, error, log=None):
        received = now()
        with closing(self.connect()) as db, db:
            inserted = db.execute('INSERT OR IGNORE INTO feedback VALUES (?, ?, ?, ?, ?)',
                                  (report_id, received, version, description, error))
            if inserted.rowcount and log is not None:
                db.execute('INSERT INTO feedback_logs (feedback_id, content) VALUES (?, ?)', (report_id, log))
            stored = db.execute('''SELECT feedback.version, feedback.description, feedback.error, feedback_logs.content
                                   FROM feedback LEFT JOIN feedback_logs ON feedback_logs.feedback_id = feedback.id
                                   WHERE feedback.id=?''', (report_id,)).fetchone()
            if stored != (version, description, error, log):
                return None
            db.execute('''INSERT INTO tickets(feedback_id, code, updated) VALUES (?, ?, ?)
                          ON CONFLICT(feedback_id) DO NOTHING''',
                       (report_id, _ticket_code(), received))
            return db.execute('SELECT code FROM tickets WHERE feedback_id=?', (report_id,)).fetchone()[0]

    def lookup(self, code):
        entered = code.strip().upper()
        if re.fullmatch(r'ME(?:-[0-9A-F]{6}){4}', entered):
            return self._record('tickets.code=?', entered)
        try:
            report_id = str(UUID(entered))
        except ValueError:
            return None
        return self._record('tickets.feedback_id=?', report_id)

    def get(self, number):
        return self._record('tickets.number=?', number)

    def get_log(self, feedback_id):
        with closing(self.connect()) as db:
            row = db.execute('SELECT content FROM feedback_logs WHERE feedback_id=?', (feedback_id,)).fetchone()
            return row[0] if row is not None else None

    def _record(self, clause, value):
        with closing(self.connect()) as db:
            db.row_factory = sqlite3.Row
            return db.execute('''SELECT tickets.*, feedback.received, feedback.description, feedback.version,
                                        feedback.error FROM tickets JOIN feedback ON feedback.id=tickets.feedback_id
                                 WHERE ''' + clause, (value,)).fetchone()

    def list(self, page, *, public=False):
        offset = (page - 1) * PAGE_SIZE
        with closing(self.connect()) as db:
            db.row_factory = sqlite3.Row
            if public:
                return db.execute('''SELECT number, state, updated, public_title, public_summary FROM tickets
                                     WHERE published=1 ORDER BY updated DESC, number DESC LIMIT ? OFFSET ?''',
                                  (PAGE_SIZE + 1, offset)).fetchall()
            return db.execute('''SELECT tickets.*, feedback.description, feedback.version
                                 FROM tickets JOIN feedback ON feedback.id=tickets.feedback_id
                                 ORDER BY CASE state WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,
                                          updated DESC, number DESC LIMIT ? OFFSET ?''',
                              (PAGE_SIZE + 1, offset)).fetchall()

    def update(self, number, state, reply, title, summary, published):
        if (state not in STATES or len(reply) > 4000 or len(title) > 120 or len(summary) > 2000
                or (published and not title)):
            raise ValueError('请填写有效的状态和字段。公开工单需要公开标题。')
        with closing(self.connect()) as db, db:
            result = db.execute('''UPDATE tickets SET state=?, updated=?, reply=?, public_title=?,
                                  public_summary=?, published=? WHERE number=?''',
                                (state, now(), reply, title, summary, int(published), number))
            return result.rowcount == 1
