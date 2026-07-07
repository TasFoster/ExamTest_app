# -*- coding: utf-8 -*-
"""
Админ-приложение: подготовка и сборка тест-приложения.

Что делает:
  1. Загружает исходный банк вопросов (questions.json).
  2. Позволяет задать настройки теста: режим (единый тест / билеты), размер билета,
     число попыток, лимит времени, порог зачёта, перемешивание.
  3. Задаёт пароль администратора (для сброса попыток в тест-приложении).
  4. Шифрует банк вопросов и вшивает его внутрь DroneTest.exe (через PyInstaller).

Итог: готовый DroneTest.exe с зашифрованными вопросами внутри — раздаётся студентам.
Требуется установленный Python; PyInstaller при отсутствии предлагается доустановить.

Запуск:  python admin_app.py
"""

import os
import re
import sys
import json
import queue
import hashlib
import threading
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import crypto_util as cu

HERE = os.path.dirname(os.path.abspath(__file__))
TEST_APP = os.path.join(HERE, "test_app.py")
PAYLOAD_FILE = os.path.join(HERE, "build_payload.py")

BG = "#0f1220"
CARD = "#1b1f35"
FG = "#e8eaf2"
MUTED = "#9aa0b4"
ACCENT = "#5b8cff"
GOOD = "#3ecf8e"
BAD = "#ff6b6b"


def compute_app_id(meta):
    key = "%s|%s" % (meta.get("title", ""), meta.get("version", ""))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class AdminApp:
    def __init__(self, root):
        self.root = root
        self.data = None
        self.src_path = None
        self.log_q = queue.Queue()

        root.title("DroneTest — админ-панель сборки")
        root.configure(bg=BG)
        root.geometry("820x760")

        self._build_ui()
        self._poll_log()

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        pad = {"padx": 10, "pady": 4}
        tk.Label(self.root, text="Админ-панель: сборка тест-приложения",
                 font=("Segoe UI", 18, "bold"), bg=BG, fg=FG).pack(pady=(14, 6))

        # --- источник вопросов ---
        f_src = self._section("1. Банк вопросов (questions.json)")
        row = tk.Frame(f_src, bg=CARD); row.pack(fill="x", **pad)
        self.src_var = tk.StringVar(value="(файл не выбран)")
        tk.Entry(row, textvariable=self.src_var, font=("Segoe UI", 10), width=64,
                 bg="#12162a", fg=FG, relief="flat", state="readonly",
                 readonlybackground="#12162a").pack(side="left", ipady=4, fill="x", expand=True)
        tk.Button(row, text="Выбрать…", command=self._pick_source, bg=ACCENT, fg="white",
                  relief="flat", padx=14, cursor="hand2").pack(side="left", padx=8)
        self.src_info = tk.Label(f_src, text="", font=("Segoe UI", 9), bg=CARD, fg=MUTED)
        self.src_info.pack(anchor="w", padx=12, pady=(0, 8))

        # --- настройки теста ---
        f_cfg = self._section("2. Настройки теста")
        grid = tk.Frame(f_cfg, bg=CARD); grid.pack(fill="x", padx=12, pady=6)

        self.mode_var = tk.StringVar(value="single")
        tk.Label(grid, text="Режим:", font=("Segoe UI", 10), bg=CARD, fg=FG).grid(
            row=0, column=0, sticky="w", pady=5)
        mrow = tk.Frame(grid, bg=CARD); mrow.grid(row=0, column=1, sticky="w", padx=8)
        tk.Radiobutton(mrow, text="Единый тест (все вопросы)", value="single",
                       variable=self.mode_var, bg=CARD, fg=FG, selectcolor="#2a3560",
                       activebackground=CARD, activeforeground=FG,
                       command=self._sync_mode).pack(side="left")
        tk.Radiobutton(mrow, text="Билеты (случайный набор)", value="tickets",
                       variable=self.mode_var, bg=CARD, fg=FG, selectcolor="#2a3560",
                       activebackground=CARD, activeforeground=FG,
                       command=self._sync_mode).pack(side="left", padx=12)

        self.ticket_size = self._num_field(grid, 1, "Вопросов в билете:", 10)
        self.max_attempts = self._num_field(grid, 2, "Попыток на ПК:", 3)
        self.time_min = self._num_field(grid, 3, "Лимит времени, мин:", 60)
        self.pass_thr = self._num_field(grid, 4, "Порог зачёта, %:", 60)

        self.shuffle_q = tk.BooleanVar(value=True)
        self.shuffle_o = tk.BooleanVar(value=True)
        tk.Checkbutton(grid, text="Перемешивать вопросы", variable=self.shuffle_q,
                       bg=CARD, fg=FG, selectcolor="#12162a", activebackground=CARD,
                       activeforeground=FG).grid(row=5, column=0, columnspan=2, sticky="w", pady=3)
        tk.Checkbutton(grid, text="Перемешивать варианты ответов", variable=self.shuffle_o,
                       bg=CARD, fg=FG, selectcolor="#12162a", activebackground=CARD,
                       activeforeground=FG).grid(row=6, column=0, columnspan=2, sticky="w", pady=3)

        # --- пароль администратора ---
        f_pw = self._section("3. Пароль администратора (сброс попыток в тесте)")
        prow = tk.Frame(f_pw, bg=CARD); prow.pack(fill="x", padx=12, pady=6)
        tk.Label(prow, text="Пароль:", font=("Segoe UI", 10), bg=CARD, fg=FG).pack(side="left")
        self.pw1 = tk.StringVar()
        self.pw2 = tk.StringVar()
        tk.Entry(prow, textvariable=self.pw1, show="•", font=("Segoe UI", 10), width=22,
                 bg="#12162a", fg=FG, relief="flat").pack(side="left", padx=8, ipady=4)
        tk.Label(prow, text="Повтор:", font=("Segoe UI", 10), bg=CARD, fg=FG).pack(side="left")
        tk.Entry(prow, textvariable=self.pw2, show="•", font=("Segoe UI", 10), width=22,
                 bg="#12162a", fg=FG, relief="flat").pack(side="left", padx=8, ipady=4)

        # --- вывод ---
        f_out = self._section("4. Сборка")
        orow = tk.Frame(f_out, bg=CARD); orow.pack(fill="x", padx=12, pady=6)
        tk.Label(orow, text="Имя exe:", font=("Segoe UI", 10), bg=CARD, fg=FG).pack(side="left")
        self.exe_name = tk.StringVar(value="DroneTest")
        tk.Entry(orow, textvariable=self.exe_name, font=("Segoe UI", 10), width=20,
                 bg="#12162a", fg=FG, relief="flat").pack(side="left", padx=8, ipady=4)
        tk.Label(orow, text="Папка вывода:", font=("Segoe UI", 10), bg=CARD, fg=FG).pack(side="left")
        self.out_dir = tk.StringVar(value=os.path.join(HERE, "dist"))
        tk.Entry(orow, textvariable=self.out_dir, font=("Segoe UI", 10), width=28,
                 bg="#12162a", fg=FG, relief="flat").pack(side="left", padx=6, ipady=4)
        tk.Button(orow, text="…", command=self._pick_outdir, bg="#33384f", fg=FG,
                  relief="flat", padx=8, cursor="hand2").pack(side="left")

        self.build_btn = tk.Button(f_out, text="СОБРАТЬ EXE", command=self._build,
                                   bg=GOOD, fg="white", font=("Segoe UI", 12, "bold"),
                                   relief="flat", padx=30, pady=8, cursor="hand2")
        self.build_btn.pack(pady=10)

        # --- лог ---
        self.log = tk.Text(self.root, height=10, bg="#0b0e1a", fg="#c8e1ff",
                           font=("Consolas", 9), relief="flat", wrap="word")
        self.log.pack(fill="both", expand=True, padx=14, pady=(4, 12))
        self._log("Готово. Выберите questions.json и настройте параметры.")

        self._sync_mode()

    def _section(self, title):
        wrap = tk.Frame(self.root, bg=CARD)
        wrap.pack(fill="x", padx=14, pady=6)
        tk.Label(wrap, text=title, font=("Segoe UI", 11, "bold"), bg=CARD, fg=ACCENT,
                 anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        return wrap

    def _num_field(self, parent, r, label, default):
        tk.Label(parent, text=label, font=("Segoe UI", 10), bg=CARD, fg=FG).grid(
            row=r, column=0, sticky="w", pady=5)
        var = tk.StringVar(value=str(default))
        e = tk.Entry(parent, textvariable=var, font=("Segoe UI", 10), width=10,
                     bg="#12162a", fg=FG, relief="flat")
        e.grid(row=r, column=1, sticky="w", padx=8, ipady=3)
        return var

    def _sync_mode(self):
        # Поле «вопросов в билете» активно только в режиме билетов (визуально не
        # блокируем, но подсказываем).
        pass

    # ------------------------------------------------------------- действия
    def _pick_source(self):
        path = filedialog.askopenfilename(
            title="Выберите банк вопросов",
            filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            messagebox.showerror("Ошибка", "Не удалось прочитать JSON:\n%s" % e)
            return
        qs = data.get("questions")
        if not isinstance(qs, list) or not qs:
            messagebox.showerror("Ошибка", "В файле нет списка 'questions'.")
            return
        self.data = data
        self.src_path = path
        self.src_var.set(path)
        meta = data.get("meta", {})
        self.src_info.config(text="Загружено: %d вопросов · «%s» · app_id=%s"
                             % (len(qs), meta.get("title", "без названия"),
                                compute_app_id(meta)))
        # Подхватываем существующий config, если есть.
        cfg = data.get("config") or {}
        if cfg:
            self.mode_var.set(cfg.get("mode", "single"))
            self.ticket_size.set(str(cfg.get("ticket_size", 10)))
            self.max_attempts.set(str(cfg.get("max_attempts", 3)))
            self.time_min.set(str(int(cfg.get("time_limit_sec", 3600)) // 60))
            self.pass_thr.set(str(cfg.get("pass_threshold", 60)))
            self.shuffle_q.set(bool(cfg.get("shuffle_questions", True)))
            self.shuffle_o.set(bool(cfg.get("shuffle_options", True)))
        self._log("Загружен банк: %s (%d вопросов)." % (os.path.basename(path), len(qs)))

    def _pick_outdir(self):
        d = filedialog.askdirectory(title="Папка для готового exe")
        if d:
            self.out_dir.set(d)

    def _collect_config(self):
        def as_int(var, name, lo, hi):
            try:
                v = int(var.get())
            except ValueError:
                raise ValueError("Поле «%s» должно быть числом." % name)
            if not (lo <= v <= hi):
                raise ValueError("Поле «%s»: допустимо %d..%d." % (name, lo, hi))
            return v

        return {
            "mode": self.mode_var.get(),
            "ticket_size": as_int(self.ticket_size, "Вопросов в билете", 1, 100000),
            "max_attempts": as_int(self.max_attempts, "Попыток на ПК", 1, 1000),
            "time_limit_sec": as_int(self.time_min, "Лимит времени", 1, 100000) * 60,
            "pass_threshold": as_int(self.pass_thr, "Порог зачёта", 0, 100),
            "shuffle_questions": bool(self.shuffle_q.get()),
            "shuffle_options": bool(self.shuffle_o.get()),
        }

    def _build(self):
        if self.data is None:
            messagebox.showwarning("Нет данных", "Сначала выберите questions.json.")
            return
        try:
            cfg = self._collect_config()
        except ValueError as e:
            messagebox.showerror("Проверьте настройки", str(e))
            return
        pw1, pw2 = self.pw1.get(), self.pw2.get()
        if len(pw1) < 4:
            messagebox.showerror("Пароль", "Пароль администратора минимум 4 символа.")
            return
        if pw1 != pw2:
            messagebox.showerror("Пароль", "Пароли не совпадают.")
            return
        name = self.exe_name.get().strip() or "DroneTest"
        if not re.match(r"^[A-Za-z0-9_\-]+$", name):
            messagebox.showerror("Имя exe", "Только латиница, цифры, _ и -.")
            return
        if cfg["mode"] == "tickets" and cfg["ticket_size"] > len(self.data["questions"]):
            if not messagebox.askyesno(
                    "Размер билета",
                    "Вопросов в билете (%d) больше, чем в банке (%d).\n"
                    "Билет будет содержать все вопросы. Продолжить?"
                    % (cfg["ticket_size"], len(self.data["questions"]))):
                return

        self.build_btn.config(state="disabled", text="СБОРКА…")
        threading.Thread(target=self._build_worker,
                         args=(cfg, pw1, name, self.out_dir.get()), daemon=True).start()

    # ------------------------------------------------------- рабочий поток
    def _build_worker(self, cfg, password, name, out_dir):
        try:
            self._ensure_pyinstaller()

            data = dict(self.data)
            data["config"] = cfg
            meta = data.get("meta", {})
            app_id = compute_app_id(meta)

            self._log("Шифрование банка вопросов…")
            salt = cu.new_salt()
            key = cu.derive_key(salt)
            blob = cu.encrypt(json.dumps(data, ensure_ascii=False).encode("utf-8"), key)
            admin = cu.hash_password(password)

            payload = (
                "# -*- coding: utf-8 -*-\n"
                "# АВТОСГЕНЕРИРОВАНО admin_app.py. Не редактировать вручную.\n"
                "BUILD = {\n"
                "    \"app_id\": %r,\n"
                "    \"salt\": %r,\n"
                "    \"blob\": %r,\n"
                "    \"admin\": %r,\n"
                "}\n" % (app_id, cu.b64(salt), cu.b64(blob), admin)
            )
            with open(PAYLOAD_FILE, "w", encoding="utf-8") as f:
                f.write(payload)
            self._log("Встроенный банк подготовлен (app_id=%s)." % app_id)

            os.makedirs(out_dir, exist_ok=True)
            work = os.path.join(HERE, "build")
            cmd = [
                sys.executable, "-m", "PyInstaller", "--onefile", "--windowed",
                "--clean", "--name", name,
                "--distpath", out_dir,
                "--workpath", work,
                "--specpath", work,
                "--hidden-import", "build_payload",
                "--hidden-import", "crypto_util",
                "--hidden-import", "attempt_guard",
                TEST_APP,
            ]
            self._log("Запуск PyInstaller… (это может занять 1–3 минуты)")
            proc = subprocess.Popen(cmd, cwd=HERE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True,
                                    encoding="utf-8", errors="replace")
            for line in proc.stdout:
                line = line.rstrip()
                if line:
                    self._log(line)
            code = proc.wait()

            if code == 0:
                exe_path = os.path.join(out_dir, name + ".exe")
                self._log("─" * 50)
                self._log("ГОТОВО. Собран: %s" % exe_path)
                self._done(True, exe_path)
            else:
                self._log("PyInstaller завершился с ошибкой (код %d)." % code)
                self._done(False, None)
        except Exception as e:
            self._log("ОШИБКА сборки: %s" % e)
            self._done(False, None)
        finally:
            # Убираем сгенерированный payload, чтобы вопросы/ответы не остались
            # в открытом виде в каталоге исходников.
            try:
                if os.path.exists(PAYLOAD_FILE):
                    os.remove(PAYLOAD_FILE)
            except Exception:
                pass

    def _ensure_pyinstaller(self):
        try:
            import PyInstaller  # noqa: F401
            return
        except ImportError:
            pass
        self._log("PyInstaller не найден. Устанавливаю (pip install pyinstaller)…")
        proc = subprocess.Popen(
            [sys.executable, "-m", "pip", "install", "pyinstaller"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="replace")
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                self._log(line)
        if proc.wait() != 0:
            raise RuntimeError("Не удалось установить PyInstaller.")
        self._log("PyInstaller установлен.")

    # --------------------------------------------------------------- лог/UI
    def _log(self, msg):
        self.log_q.put(msg)

    def _done(self, ok, exe_path):
        def apply():
            self.build_btn.config(state="normal", text="СОБРАТЬ EXE")
            if ok:
                messagebox.showinfo("Готово", "Сборка завершена:\n%s" % exe_path)
            else:
                messagebox.showerror("Ошибка", "Сборка не удалась. Смотрите лог.")
        self.root.after(0, apply)

    def _poll_log(self):
        try:
            while True:
                msg = self.log_q.get_nowait()
                self.log.insert("end", msg + "\n")
                self.log.see("end")
        except queue.Empty:
            pass
        self.root.after(120, self._poll_log)


def main():
    root = tk.Tk()
    AdminApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
