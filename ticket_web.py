"""HTML pages for ticket lookup and staff triage."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
from http.cookies import CookieError, SimpleCookie
import re
from secrets import compare_digest, token_urlsafe
import sqlite3
from threading import Lock
from time import monotonic
from urllib.parse import parse_qs

from ticket_store import PAGE_SIZE, STATES


COOKIE = 'multiextract_staff'
SESSION_AGE = 12 * 60 * 60
DETAIL_PATH = re.compile(r'/admin/tickets/([1-9][0-9]{0,9})')
CSS = """
:root { color-scheme: light; font-family: system-ui, "Microsoft YaHei", sans-serif; color: #17263a; background: #f2f5f8; }
* { box-sizing: border-box; }
body { margin: 0; }
header { background: #15283d; color: #fff; }
nav, main { width: min(900px, calc(100% - 32px)); margin: auto; }
nav { min-height: 64px; display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
nav a { color: #dce8f6; }
nav strong { margin-right: auto; }
main { padding: 28px 0 52px; }
h1 { font-size: clamp(24px, 4vw, 34px); margin: 0 0 18px; }
h2 { font-size: 20px; margin: 0 0 12px; }
a { color: #185b9a; }
.panel, article { background: #fff; border: 1px solid #dce4ed; border-radius: 12px; padding: 20px; margin: 0 0 16px; }
.row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.muted, time { color: #4e6074; font-size: .92rem; }
.body { white-space: pre-wrap; overflow-wrap: anywhere; margin: 10px 0; }
.task-log { max-height: 30rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.state { display: inline-block; padding: 4px 9px; border-radius: 6px; background: #e8eef5; font-size: .9rem; }
.state-open { background: #fff1d6; } .state-in_progress { background: #dbedff; } .state-resolved { background: #d8f3e6; }
label { display: block; margin: 10px 0 5px; font-weight: 600; }
input:not([type=checkbox]), select, textarea { width: 100%; padding: 9px 10px; font: inherit; border: 1px solid #aab9c9; border-radius: 6px; }
textarea { resize: vertical; min-height: 84px; }
button { margin-top: 10px; background: #195893; border: 0; border-radius: 6px; color: white; padding: 9px 14px; font: inherit; cursor: pointer; }
nav form button { margin: 0; background: #324e6a; }
code { overflow-wrap: anywhere; }
.notice { border-left: 4px solid #a55029; padding: 10px 14px; background: #fff0e5; }
.pagination { display: flex; gap: 16px; }
"""


def _format_time(value):
    local = datetime.fromisoformat(value).astimezone(timezone(timedelta(hours=8)))
    return local.strftime('%Y-%m-%d %H:%M')


def _state(key):
    return f'<span class="state state-{key}">{STATES[key]}</span>'


def _pagination(base, page, more):
    previous = f'<a href="{base}?page={page - 1}">上一页</a>' if page > 1 else ''
    following = f'<a href="{base}?page={page + 1}">下一页</a>' if more else ''
    return f'<div class="pagination">{previous}{following}</div>'


def _parse_page(query):
    raw = parse_qs(query, max_num_fields=16).get('page', ['1'])[0]
    return max(1, int(raw)) if re.fullmatch(r'[0-9]{1,7}', raw) else 1


def _csrf(token):
    return f'<input type="hidden" name="csrf" value="{token}">'


class TicketWeb:
    def __init__(self, store, data_dir):
        self.store = store
        self.credential = data_dir / 'ticket-admin.sha256'
        self.lock = Lock()
        self.sessions = {}
        self.login_attempts = {}

    def _session(self, request):
        try:
            cookie = SimpleCookie(request.headers.get('Cookie', ''))
        except CookieError:
            return None, None
        if COOKIE not in cookie:
            return None, None
        key = cookie[COOKIE].value
        with self.lock:
            data = self.sessions.get(key)
            if data and data[0] > monotonic():
                return key, data[1]
            self.sessions.pop(key, None)
        return None, None

    def _new_session(self):
        key, csrf = token_urlsafe(24), token_urlsafe(24)
        current = monotonic()
        with self.lock:
            self.sessions = {k: session for k, session in self.sessions.items() if session[0] > current}
            if len(self.sessions) >= 48:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[key] = (current + SESSION_AGE, csrf)
        return key

    @staticmethod
    def _page(request, title, body, *, status=200, csrf=None):
        staff = (f'<a href="/admin/tickets">管理工单</a><form action="/admin/logout" method="post">'
                 f'{_csrf(csrf)}<button type="submit">退出</button></form>') if csrf else ''
        content = f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · MultiExtract</title><style>{CSS}</style>
<header><nav><strong>MultiExtract 工单</strong><a href="/tickets">公开工单与编号查询</a>{staff}</nav></header>
<main><h1>{escape(title)}</h1>{body}</main></html>'''.encode('utf-8')
        request.send_response(status)
        request.send_header('Content-Type', 'text/html; charset=utf-8')
        request.send_header('Content-Length', str(len(content)))
        request.send_header('Cache-Control', 'no-store')
        request.send_header('Referrer-Policy', 'no-referrer')
        request.send_header('X-Content-Type-Options', 'nosniff')
        request.send_header('Content-Security-Policy',
                            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        request.end_headers()
        request.wfile.write(content)

    @staticmethod
    def _redirect(request, destination, cookie=None):
        request.send_response(303)
        request.send_header('Location', destination)
        request.send_header('Content-Length', '0')
        request.send_header('Cache-Control', 'no-store')
        if cookie is not None:
            age = SESSION_AGE if cookie else 0
            request.send_header('Set-Cookie', f'{COOKIE}={cookie}; Max-Age={age}; Path=/admin; HttpOnly; Secure; SameSite=Strict')
        request.end_headers()

    def _public_list(self, request, page):
        records = self.store.list(page, public=True)
        cards = ''.join(f'''<article><div class="row"><h2>{escape(r['public_title'])}</h2>{_state(r['state'])}</div>
<p class="muted">公开工单 #{r['number']} · 更新于 {_format_time(r['updated'])}</p>
<p class="body">{escape(r['public_summary'])}</p></article>''' for r in records[:PAGE_SIZE])
        lookup = '''<form action="/tickets/lookup" method="post" class="panel">
<label for="number">凭编号查询自己的工单</label>
<input id="number" name="number" maxlength="64" required placeholder="粘贴提交后显示的编号">
<button type="submit">查询工单</button></form>'''
        self._page(request, '公开工单', lookup + (cards or '<p class="muted">此页暂无公开工单。</p>')
                   + _pagination('/tickets', page, len(records) > PAGE_SIZE))

    def _private_result(self, request, code):
        record = self.store.lookup(code)
        if record is None:
            self._page(request, '未找到工单',
                       '<p class="notice">请核对客户端显示的编号。</p><a href="/tickets">返回查询</a>', status=404)
            return
        body = f'''<section class="panel">
<div class="row">{_state(record['state'])}<span class="muted">更新于 {_format_time(record['updated'])}</span></div>
<p><code>{escape(record['code'])}</code></p>
<h2>提交的问题</h2><p class="body">{escape(record['description'])}</p>
<h2>处理回复</h2><p class="body">{escape(record['reply'] or '暂无处理回复。')}</p>
</section><a href="/tickets">返回工单列表</a>'''
        self._page(request, '查询结果', body)

    def _login_page(self, request, message='', status=200):
        notice = f'<p class="notice">{escape(message)}</p>' if message else ''
        self._page(request, '工单管理登录', f'''<form class="panel" method="post" action="/admin/tickets">
{notice}<label for="password">管理密码</label>
<input id="password" name="password" type="password" maxlength="128" autocomplete="current-password" required>
<button type="submit">登录</button></form>''', status=status)

    def _login(self, request, password):
        try:
            expected = self.credential.read_text(encoding='ascii').strip()
        except (OSError, ValueError):
            self._login_page(request, '管理员登录尚未配置。', 503)
            return
        now = monotonic()
        with self.lock:
            self.login_attempts = {ip: stamp for ip, stamp in self.login_attempts.items() if stamp > now - 3}
            ip = request.client_address[0]
            limited = ip in self.login_attempts
            self.login_attempts[ip] = now
        if limited:
            self._login_page(request, '请稍候几秒后重试。', 429)
        elif (not 1 <= len(password) <= 128
              or not compare_digest(sha256(password.encode()).hexdigest(), expected)):
            self._login_page(request, '管理密码不正确。', 403)
        else:
            self._redirect(request, '/admin/tickets', self._new_session())

    def _admin_list(self, request, page, csrf):
        records = self.store.list(page)
        cards = ''.join(f'''<article><div class="row"><a href="/admin/tickets/{r['number']}">
工单 #{r['number']} · {escape((r['public_title'] or r['description'])[:90])}</a>{_state(r['state'])}</div>
<p class="muted">版本 {escape(r['version'])} · 更新于 {_format_time(r['updated'])} ·
{'已公开摘要' if r['published'] else '私下处理'}</p></article>''' for r in records[:PAGE_SIZE])
        self._page(request, '管理工单', (cards or '<p class="muted">此页暂无工单。</p>')
                   + _pagination('/admin/tickets', page, len(records) > PAGE_SIZE), csrf=csrf)

    def _admin_detail(self, request, number, csrf, message='', status=200):
        record = self.store.get(number)
        if record is None:
            self._page(request, '未找到工单', '<a href="/admin/tickets">返回管理列表</a>', status=404, csrf=csrf)
            return
        selected = record['state']
        options = ''.join(f'<option value="{key}" {"selected" if key == selected else ""}>{label}</option>'
                          for key, label in STATES.items())
        checked = 'checked' if record['published'] else ''
        notice = f'<p class="notice">{escape(message)}</p>' if message else ''
        log = self.store.get_log(record['feedback_id'])
        attachment = (f'<details class="panel"><summary>本次任务日志（仅管理员可见）</summary>'
                      f'<pre class="task-log">{escape(log)}</pre></details>') if log else ''
        body = f'''<section class="panel">
<div class="row">{_state(selected)}<span class="muted">收到于 {_format_time(record['received'])}（北京时间）</span></div>
<p>查询编号 <code>{escape(record['code'])}</code></p>
<p class="muted">版本 {escape(record['version'])} · 错误代码 {escape(record['error'] or '未附带')}</p>
<p class="body">{escape(record['description'])}</p></section>{attachment}
<form method="post" action="/admin/tickets/{number}" class="panel">{_csrf(csrf)}{notice}
<label for="state">状态</label><select id="state" name="state">{options}</select>
<label for="reply">回复给提交者</label>
<textarea id="reply" name="reply" maxlength="4000">{escape(record['reply'])}</textarea>
<label for="title">公开标题</label><input id="title" name="title" maxlength="120" value="{escape(record['public_title'])}">
<label for="summary">公开摘要</label>
<textarea id="summary" name="summary" maxlength="2000">{escape(record['public_summary'])}</textarea>
<label><input type="checkbox" name="published" value="1" {checked}> 在公开列表显示标题、摘要和处理状态</label>
<button type="submit">保存工单</button></form><a href="/admin/tickets">返回管理列表</a>'''
        self._page(request, f'工单 #{number}', body, status=status, csrf=csrf)

    @staticmethod
    def _fields(request):
        if request.headers.get_content_type() != 'application/x-www-form-urlencoded':
            raise ValueError('invalid form content type')
        length = int(request.headers.get('Content-Length', '0'))
        if request.headers.get('Transfer-Encoding') or not 0 < length <= 98304:
            raise ValueError('invalid form size')
        raw = request.rfile.read(length).decode('utf-8')
        return {k: values[0] for k, values in parse_qs(raw, max_num_fields=12).items()}

    def get(self, request, path, query):
        match = DETAIL_PATH.fullmatch(path)
        if path not in ('/tickets', '/admin/tickets') and not match:
            return False
        try:
            if path == '/tickets':
                self._public_list(request, _parse_page(query))
            else:
                _, csrf = self._session(request)
                if not csrf:
                    self._login_page(request)
                elif match:
                    self._admin_detail(request, int(match[1]), csrf)
                else:
                    self._admin_list(request, _parse_page(query), csrf)
        except ValueError:
            self._page(request, '请求格式错误', '<a href="/tickets">返回工单列表</a>', status=400)
        except sqlite3.Error:
            self._page(request, '工单暂时无法读取', '<a href="/tickets">重试</a>', status=503)
        return True

    def post(self, request, path):
        match = DETAIL_PATH.fullmatch(path)
        if path not in ('/tickets/lookup', '/admin/tickets', '/admin/logout') and not match:
            return False
        try:
            fields = self._fields(request)
            if path == '/tickets/lookup':
                code = fields.get('number', '')
                self._private_result(request, code if len(code) <= 64 else '')
            elif path == '/admin/tickets':
                self._login(request, fields.get('password', ''))
            else:
                self._admin_post(request, path, match, fields)
        except (ValueError, TimeoutError):
            self._page(request, '表单格式错误', '<a href="/tickets">返回工单列表</a>', status=400)
        except sqlite3.Error:
            self._page(request, '工单暂时无法保存', '<p>请稍后重试。</p>', status=503)
        return True

    def _admin_post(self, request, path, match, fields):
        key, csrf = self._session(request)
        if not csrf or not compare_digest(csrf.encode(), fields.get('csrf', '').encode()):
            self._page(request, '操作授权已失效', '<a href="/admin/tickets">重新打开管理页</a>', status=403)
        elif path == '/admin/logout':
            with self.lock:
                self.sessions.pop(key, None)
            self._redirect(request, '/admin/tickets', '')
        else:
            number = int(match[1])
            try:
                found = self.store.update(number, fields.get('state', ''), fields.get('reply', '').strip(),
                                          fields.get('title', '').strip(), fields.get('summary', '').strip(),
                                          fields.get('published') == '1')
            except ValueError as exc:
                self._admin_detail(request, number, csrf, str(exc), 400)
                return
            if found:
                self._redirect(request, f'/admin/tickets/{number}')
            else:
                self._admin_detail(request, number, csrf)
