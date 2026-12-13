"""Tk controls for MultiExtract's optional update and feedback service."""

from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import messagebox, ttk
from uuid import uuid4
import webbrowser

from service_client import check_update, feedback_log_text, send_feedback


def _run_request(events, operation, request, *args):
    try:
        result = request(*args)
    except Exception as exc:
        events.put((operation, None, str(exc)))
    else:
        events.put((operation, result, None))


class ServiceControls:
    def __init__(self, root, version, url, current_error, current_log, *, feedback_url=None):
        self.root, self.version, self.url = root, version, url
        self.feedback_url = url if feedback_url is None else feedback_url
        self.current_error = current_error
        self.current_log = current_log
        self.events = Queue()
        self.checking = False
        self.manual = False
        self.notified = None
        self.feedback = None
        if url:
            root.after(2000, self._automatic_check)

    def _automatic_check(self):
        self._check()
        self.root.after(3600000, self._automatic_check)

    def check_manually(self):
        if not self.url:
            messagebox.showinfo('检查更新', '此安装包尚未配置更新服务器。', parent=self.root)
            return
        self.manual = True
        self._check()

    def _check(self):
        if not self.checking:
            Thread(target=_run_request, args=(self.events, 'update', check_update, self.url, self.version),
                   daemon=True).start()
            self.checking = True

    def open_feedback(self):
        if self.feedback is not None and self.feedback.window.winfo_exists():
            self.feedback.window.lift()
            self.feedback.text.focus_set()
        else:
            self.feedback = FeedbackForm(self)

    def open_tickets(self):
        if self.feedback_url:
            link = self.feedback_url + '/tickets'
            try:
                if webbrowser.open(link):
                    return
            except (OSError, webbrowser.Error):
                pass
            messagebox.showinfo('工单查询', link, parent=self.root)

    def poll(self):
        while True:
            try:
                operation, result, error = self.events.get_nowait()
            except Empty:
                return
            if operation == 'update':
                self._show_update(result, error)
            elif self.feedback is not None and self.feedback.window.winfo_exists():
                self.feedback.finish(result, error)

    def _show_update(self, release, error):
        manual = self.manual
        self.checking = self.manual = False
        if error:
            if manual:
                messagebox.showwarning('检查更新', '暂时无法获取更新，请稍后重试。', parent=self.root)
            return
        if release is None:
            if manual:
                messagebox.showinfo('检查更新', f'当前版本 {self.version} 已是最新。', parent=self.root)
            return
        version = release['version']
        if not manual and self.notified == version:
            return
        self.notified = version
        answer = messagebox.askyesno('发现新版本', f'破壳解压 {version} 已发布。\n\n'
                                     f'{release["notes"]}\n\n是否打开下载页面？', parent=self.root)
        if answer and not webbrowser.open(release['url']):
            messagebox.showinfo('下载链接', release['url'], parent=self.root)


class FeedbackForm:
    def __init__(self, service):
        self.service = service
        self.window = window = tk.Toplevel(service.root)
        window.title('问题反馈')
        window.transient(service.root)
        window.geometry('540x365')
        window.minsize(420, 315)
        frame = ttk.Frame(window, padding=14)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='请描述遇到的问题和复现步骤。请勿填写解压密码。').pack(anchor='w')
        self.text = tk.Text(frame, height=7, wrap='word', undo=True)
        self.text.pack(fill='both', expand=True, pady=(8, 6))
        self.error = service.current_error()
        self.include_error = tk.BooleanVar(master=window)
        if self.error:
            ttk.Checkbutton(frame, text=f'附上当前任务的错误代码 {self.error}',
                            variable=self.include_error).pack(anchor='w')
        self.task_log = feedback_log_text(service.current_log())
        self.include_log = tk.BooleanVar(master=window, value=bool(self.task_log))
        self.log_option = ttk.Checkbutton(frame, variable=self.include_log,
                                          text='附上本次任务日志（可能包含文件名和路径）' if self.task_log
                                          else '附上本次任务日志（当前任务没有日志）',
                                          state='normal' if self.task_log else 'disabled')
        self.log_option.pack(anchor='w')
        self.status = tk.StringVar(master=window, value='提交时会发送填写的内容及软件版本。'
                                   if service.feedback_url else '此安装包尚未配置反馈服务器。')
        ttk.Label(frame, textvariable=self.status, wraplength=380).pack(anchor='w', pady=6)
        actions = ttk.Frame(frame)
        actions.pack(fill='x')
        self.send_button = ttk.Button(actions, text='提交反馈', command=self.send,
                                      state='normal' if service.feedback_url else 'disabled')
        self.send_button.pack(side='right')
        self.close_button = ttk.Button(actions, text='关闭', command=self.close)
        self.close_button.pack(side='right', padx=6)
        if service.feedback_url:
            ttk.Button(actions, text='查询工单', command=service.open_tickets).pack(side='left')
        self.copy_button = ttk.Button(actions, text='复制编号', command=self.copy_number)
        window.protocol('WM_DELETE_WINDOW', self.close)
        self.payload = None
        self.sending = False
        self.ticket_number = None
        self.text.focus_set()

    def close(self):
        if not self.sending:
            self.window.destroy()

    def send(self):
        description = self.text.get('1.0', 'end-1c').strip()
        if not 1 <= len(description) <= 4000:
            self.status.set('请填写 1 到 4000 字的描述。')
            return
        error = self.error if self.include_error.get() else None
        log = self.task_log if self.include_log.get() else None
        if (self.payload is None or self.payload['description'] != description
                or self.payload['error'] != error or self.payload.get('log') != log):
            self.payload = {'id': str(uuid4()), 'description': description, 'error': error,
                            'version': self.service.version}
            if log:
                self.payload['log'] = log
        self.sending = True
        self.status.set('正在提交…')
        for widget in (self.text, self.send_button, self.close_button, self.log_option):
            widget.configure(state='disabled')
        Thread(target=_run_request, args=(self.service.events, 'feedback', send_feedback,
                                         self.service.feedback_url, self.payload), daemon=True).start()

    def finish(self, ticket_number, error):
        self.sending = False
        self.close_button.configure(state='normal')
        if error:
            self.status.set('提交失败。内容已保留，可以重试。')
            self.text.configure(state='normal')
            self.send_button.configure(state='normal')
            if self.task_log:
                self.log_option.configure(state='normal')
        else:
            self.ticket_number = ticket_number
            self.status.set(f'工单已创建。查询编号 {ticket_number}')
            self.copy_button.pack(side='left', padx=(6, 0))

    def copy_number(self):
        if self.ticket_number:
            self.window.clipboard_clear()
            self.window.clipboard_append(self.ticket_number)
            self.status.set(f'已复制查询编号 {self.ticket_number}')
