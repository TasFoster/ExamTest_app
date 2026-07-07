# -*- coding: utf-8 -*-
"""
Диагностический тест — автономные дроны (Clover / ROS / Gazebo / PX4 / CV).

Режим: диагностика (без подсказок во время теста).
Антисписывание: полноэкранный kiosk, блокировка Alt+Tab / Win / Alt+F4 / Ctrl+Esc
                через низкоуровневый клавиатурный хук (WH_KEYBOARD_LL, только ctypes).
Выход: только после завершения теста. Проходящий предупреждается на старте.
Результат: results_<имя>_<дата>.json рядом с приложением (exe), с полным разбором.

Собирается в один .exe через PyInstaller (--onefile). questions.json бандлится внутрь,
но при наличии questions.json рядом с exe используется внешний файл.
"""

import os
import sys
import json
import random
import ctypes
import ctypes.wintypes as wt
import threading
import datetime
import tkinter as tk
from tkinter import font as tkfont

# ----------------------------------------------------------------------------
# Пути: где искать questions.json и куда писать результат (рядом с exe/скриптом)
# ----------------------------------------------------------------------------

def app_dir():
    """Каталог, где лежит exe (или скрипт при запуске из исходников)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def resource_dir():
    """Каталог с бандленными ресурсами (внутри onefile-распаковки PyInstaller)."""
    return getattr(sys, "_MEIPASS", app_dir())


def load_questions():
    """Приоритет: внешний questions.json рядом с exe -> бандленный ресурс."""
    candidates = [
        os.path.join(app_dir(), "questions.json"),
        os.path.join(resource_dir(), "questions.json"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f), path
    raise FileNotFoundError(
        "Не найден questions.json (ни рядом с приложением, ни внутри него)."
    )


# ----------------------------------------------------------------------------
# Низкоуровневый клавиатурный хук: глушим горячие клавиши переключения окон
# ----------------------------------------------------------------------------

WH_KEYBOARD_LL = 13
HC_ACTION = 0
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104

VK_TAB = 0x09
VK_ESCAPE = 0x1B
VK_LWIN = 0x5B
VK_RWIN = 0x5C
VK_F4 = 0x73
VK_CONTROL = 0x11
VK_MENU = 0x12   # Alt
VK_SHIFT = 0x10
VK_Q = 0x51      # аварийный выход проктора: Ctrl+Shift+Q

LLKHF_ALTDOWN = 0x20


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wt.DWORD),
        ("scanCode", wt.DWORD),
        ("flags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.POINTER(wt.ULONG)),
    ]


LRESULT = ctypes.c_ssize_t
HOOKPROC = ctypes.CFUNCTYPE(LRESULT, ctypes.c_int, wt.WPARAM, wt.LPARAM)

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

user32.SetWindowsHookExW.restype = wt.HHOOK
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wt.HINSTANCE, wt.DWORD]
user32.CallNextHookEx.restype = LRESULT
user32.CallNextHookEx.argtypes = [wt.HHOOK, ctypes.c_int, wt.WPARAM, wt.LPARAM]
user32.UnhookWindowsHookEx.argtypes = [wt.HHOOK]
user32.GetAsyncKeyState.restype = ctypes.c_short
user32.GetAsyncKeyState.argtypes = [ctypes.c_int]


class KeyboardGuard:
    """
    Ставит глобальный low-level hook в отдельном потоке с очередью сообщений.
    Пока active=True — блокирует переключение окон. Считает попытки обхода.
    """

    def __init__(self):
        self.active = True
        self.blocked_attempts = 0
        self.emergency = False   # выставляется по Ctrl+Shift+Q (аварийный выход)
        self._hook = None
        self._thread_id = None
        self._proc = HOOKPROC(self._handler)  # держим ссылку, иначе GC съест
        self._thread = threading.Thread(target=self._run, daemon=True)

    @staticmethod
    def _key_down(vk):
        return bool(user32.GetAsyncKeyState(vk) & 0x8000)

    def _handler(self, nCode, wParam, lParam):
        if nCode == HC_ACTION and self.active and wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
            vk = kb.vkCode
            alt = bool(kb.flags & LLKHF_ALTDOWN) or self._key_down(VK_MENU)
            ctrl = self._key_down(VK_CONTROL)
            shift = self._key_down(VK_SHIFT)

            # Аварийный выход для проктора — Ctrl+Shift+Q. Не считаем это
            # попыткой обхода; флаг подхватит watchdog в главном потоке.
            if ctrl and shift and vk == VK_Q:
                self.emergency = True
                return 1

            block = False
            if vk in (VK_LWIN, VK_RWIN):                 # клавиша Windows
                block = True
            elif vk == VK_TAB and alt:                   # Alt+Tab
                block = True
            elif vk == VK_ESCAPE and (alt or ctrl):      # Alt+Esc, Ctrl+Esc, Ctrl+Shift+Esc
                block = True
            elif vk == VK_F4 and alt:                    # Alt+F4
                block = True

            if block:
                self.blocked_attempts += 1
                return 1  # проглатываем событие, дальше по цепочке не передаём

        return user32.CallNextHookEx(None, nCode, wParam, lParam)

    def _run(self):
        self._thread_id = kernel32.GetCurrentThreadId()
        self._hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._proc, None, 0)
        if not self._hook:
            return  # не удалось поставить хук (нет прав/политика) — тихо продолжаем
        msg = wt.MSG()
        # Насос сообщений: хук WH_KEYBOARD_LL вызывается в контексте этого потока
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def start(self):
        self._thread.start()

    def release(self):
        """Снять блокировку и убрать хук (после завершения теста)."""
        self.active = False
        if self._hook:
            user32.UnhookWindowsHookEx(self._hook)
            self._hook = None
        if self._thread_id:
            # WM_QUIT = 0x0012 — выводим насос сообщений из GetMessage
            user32.PostThreadMessageW(self._thread_id, 0x0012, 0, 0)


# ----------------------------------------------------------------------------
# Приложение
# ----------------------------------------------------------------------------

TIME_LIMIT_SEC = 60 * 60          # 60 минут, авто-сдача
BG = "#0f1220"
CARD = "#1b1f35"
FG = "#e8eaf2"
MUTED = "#9aa0b4"
ACCENT = "#5b8cff"
GOOD = "#3ecf8e"
BAD = "#ff6b6b"
SEL = "#2a3560"


class TestApp:
    def __init__(self, root, data, source_path):
        self.root = root
        self.data = data
        self.meta = data.get("meta", {})
        self.topics = {t["id"]: t["name"] for t in self.meta.get("topics", [])}
        self.source_path = source_path

        # Перемешиваем вопросы и варианты
        self.questions = list(data.get("questions", []))
        random.shuffle(self.questions)
        for q in self.questions:
            if q.get("options"):
                opts = list(q["options"])
                random.shuffle(opts)
                q["_shuffled_options"] = opts

        self.answers = {}          # id -> {"selected":..., "correct":bool}
        self.idx = 0
        self.participant = ""
        self.finished = False
        self.start_dt = None
        self.remaining = TIME_LIMIT_SEC

        self.guard = KeyboardGuard()

        self._setup_window()
        self._build_fonts()
        self.show_welcome()

    # --- окно / kiosk -------------------------------------------------------

    def _setup_window(self):
        self.root.title("Диагностический тест")
        self.root.configure(bg=BG)
        self.root.attributes("-fullscreen", True)
        self.root.attributes("-topmost", True)
        self.root.protocol("WM_DELETE_WINDOW", self._deny_close)
        # Возврат фокуса + повторное «наверх», если что-то перекрыло окно
        self.root.bind("<FocusOut>", self._on_focus_out)
        self.focus_losses = 0
        self.guard.start()
        self._reassert_topmost()
        self._watchdog()

    def _reassert_topmost(self):
        if not self.finished:
            self.root.attributes("-topmost", True)
            self.root.lift()
            self.root.after(1500, self._reassert_topmost)

    def _on_focus_out(self, _event):
        # ВАЖНО: <FocusOut> на root срабатывает и на ВНУТРЕННИЕ переходы фокуса
        # (клик в поле ввода, выбор радиокнопки, открытие диалога). Нельзя
        # безусловно дёргать focus_force — иначе фокус вырывается из полей и
        # диалогов, а шторм событий подвешивает систему вместе с клав. хуком.
        # Реагируем только если фокус ушёл из приложения ЦЕЛИКОМ.
        if self.finished:
            return
        self.root.after(150, self._check_focus_left_app)

    def _check_focus_left_app(self):
        if self.finished:
            return
        try:
            # focus_displayof() == None  <=>  фокус в ДРУГОМ приложении.
            # При внутренних переходах он вернёт виджет (не None) — не трогаем.
            if self.root.focus_displayof() is None:
                self.focus_losses += 1
                self.root.deiconify()
                self.root.lift()
                self.root.focus_force()
        except Exception:
            pass

    def _watchdog(self):
        # Лёгкий сторож: подхватывает аварийный выход проктора (Ctrl+Shift+Q),
        # чтобы зависание приложения никогда не требовало перезагрузки.
        if self.finished:
            return
        if self.guard.emergency:
            self._emergency_exit()
            return
        self.root.after(200, self._watchdog)

    def _emergency_exit(self):
        self.finished = True
        try:
            self.guard.release()
        except Exception:
            pass
        try:
            self.root.attributes("-topmost", False)
        except Exception:
            pass
        self.root.destroy()

    def _deny_close(self):
        # Закрыть окно до завершения теста нельзя
        if not self.finished:
            return
        self._exit()

    # --- шрифты / утилиты ---------------------------------------------------

    def _build_fonts(self):
        self.f_title = tkfont.Font(family="Segoe UI", size=26, weight="bold")
        self.f_h = tkfont.Font(family="Segoe UI", size=18, weight="bold")
        self.f_q = tkfont.Font(family="Segoe UI", size=17)
        self.f_opt = tkfont.Font(family="Segoe UI", size=15)
        self.f_mono = tkfont.Font(family="Consolas", size=13)
        self.f_small = tkfont.Font(family="Segoe UI", size=12)
        self.f_timer = tkfont.Font(family="Consolas", size=16, weight="bold")

    def _clear(self):
        for w in self.root.winfo_children():
            w.destroy()

    def _center_card(self):
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)
        card = tk.Frame(outer, bg=CARD)
        card.place(relx=0.5, rely=0.5, anchor="center")
        return card

    # --- экран 1: приветствие / согласие / имя ------------------------------

    def show_welcome(self):
        self._clear()
        card = self._center_card()
        pad = {"padx": 60, "pady": 8}

        tk.Label(card, text=self.meta.get("title", "Диагностический тест"),
                 font=self.f_title, bg=CARD, fg=FG, wraplength=900,
                 justify="center").pack(padx=60, pady=(40, 6))
        tk.Label(card, text="Диагностический режим · %d вопросов · лимит 60 минут"
                 % len(self.questions),
                 font=self.f_small, bg=CARD, fg=MUTED).pack(**pad)

        warn = (
            "ВНИМАНИЕ. Это тест с защитой от списывания.\n\n"
            "• После старта откроется полноэкранный режим.\n"
            "• Переключение на другие окна заблокировано (Alt+Tab, клавиша Win и т.п. не работают).\n"
            "• Выйти из теста можно ТОЛЬКО пройдя его до конца.\n"
            "• Все попытки переключить окно фиксируются в результате.\n"
            "• На весь тест даётся 60 минут. По истечении — автоматическая сдача.\n\n"
            "Отвечайте самостоятельно. Удачи!"
        )
        box = tk.Label(card, text=warn, font=self.f_opt, bg="#241a2b", fg="#ffd7a8",
                       justify="left", wraplength=860, padx=24, pady=20)
        box.pack(padx=60, pady=16)

        row = tk.Frame(card, bg=CARD)
        row.pack(pady=(6, 4))
        tk.Label(row, text="Фамилия и имя / позывной:", font=self.f_opt,
                 bg=CARD, fg=FG).pack(side="left", padx=(0, 12))
        self.name_var = tk.StringVar()
        entry = tk.Entry(row, textvariable=self.name_var, font=self.f_opt, width=30,
                         bg="#12162a", fg=FG, insertbackground=FG, relief="flat")
        entry.pack(side="left", ipady=6, ipadx=6)
        entry.focus_set()

        self.err_lbl = tk.Label(card, text="", font=self.f_small, bg=CARD, fg=BAD)
        self.err_lbl.pack()

        start_btn = tk.Button(card, text="Начать тест", font=self.f_h, bg=ACCENT, fg="white",
                              activebackground="#4a76e0", activeforeground="white",
                              relief="flat", padx=40, pady=12, cursor="hand2",
                              command=self._start_test)
        start_btn.pack(pady=(14, 44))
        entry.bind("<Return>", lambda e: self._start_test())

    def _start_test(self):
        name = self.name_var.get().strip()
        if len(name) < 2:
            self.err_lbl.config(text="Введите фамилию и имя (минимум 2 символа).")
            return
        self.participant = name
        self.start_dt = datetime.datetime.now()
        self.show_question()
        self._tick()

    # --- таймер -------------------------------------------------------------

    def _tick(self):
        if self.finished:
            return
        if self.remaining <= 0:
            self.finish(auto=True)
            return
        m, s = divmod(self.remaining, 60)
        if hasattr(self, "timer_lbl") and self.timer_lbl.winfo_exists():
            color = BAD if self.remaining <= 300 else FG
            self.timer_lbl.config(text="⏱ %02d:%02d" % (m, s), fg=color)
        self.remaining -= 1
        self.root.after(1000, self._tick)

    # --- экран вопроса ------------------------------------------------------

    def show_question(self):
        self._clear()
        q = self.questions[self.idx]

        # Верхняя панель: прогресс + таймер
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=40, pady=(24, 6))
        tk.Label(top, text="Вопрос %d из %d" % (self.idx + 1, len(self.questions)),
                 font=self.f_h, bg=BG, fg=FG).pack(side="left")
        self.timer_lbl = tk.Label(top, text="", font=self.f_timer, bg=BG, fg=FG)
        self.timer_lbl.pack(side="right")
        topic = self.topics.get(q.get("topic"), q.get("topic", ""))
        tk.Label(top, text="  ·  %s  ·  %s" % (topic, q.get("difficulty", "")),
                 font=self.f_small, bg=BG, fg=MUTED).pack(side="left", padx=8)

        # Прогресс-бар (простая полоса)
        bar_bg = tk.Frame(self.root, bg="#2a2f4a", height=6)
        bar_bg.pack(fill="x", padx=40)
        frac = (self.idx + 1) / len(self.questions)
        bar = tk.Frame(bar_bg, bg=ACCENT, height=6)
        bar.place(relwidth=frac, relheight=1)

        # Тело вопроса
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=40, pady=20)

        tk.Label(body, text=q["question"], font=self.f_q, bg=BG, fg=FG,
                 wraplength=1100, justify="left").pack(anchor="w", pady=(4, 12))

        if q.get("code"):
            code = tk.Label(body, text=q["code"], font=self.f_mono, bg="#0b0e1a",
                            fg="#c8e1ff", justify="left", padx=16, pady=12)
            code.pack(anchor="w", pady=(0, 14), fill="x")

        prev = self.answers.get(q["id"], {}).get("selected")

        if q.get("type") == "numeric":
            self.answer_var = tk.StringVar(value=prev if prev is not None else "")
            row = tk.Frame(body, bg=BG)
            row.pack(anchor="w", pady=8)
            tk.Label(row, text="Ваш ответ (число):", font=self.f_opt,
                     bg=BG, fg=FG).pack(side="left", padx=(0, 12))
            e = tk.Entry(row, textvariable=self.answer_var, font=self.f_opt, width=18,
                         bg="#12162a", fg=FG, insertbackground=FG, relief="flat")
            e.pack(side="left", ipady=6, ipadx=6)
            e.focus_set()
        else:
            # single / code — радиокнопки
            self.answer_var = tk.StringVar(value=prev if prev is not None else "")
            for opt in q["_shuffled_options"]:
                rb = tk.Radiobutton(
                    body, text=opt["text"], value=opt["id"], variable=self.answer_var,
                    font=self.f_opt, bg=BG, fg=FG, selectcolor=SEL,
                    activebackground=BG, activeforeground=FG, anchor="w",
                    wraplength=1050, justify="left", padx=10, pady=8,
                    highlightthickness=0, indicatoron=True, cursor="hand2")
                rb.pack(anchor="w", fill="x", pady=3)

        # Нижняя панель навигации
        nav = tk.Frame(self.root, bg=BG)
        nav.pack(fill="x", padx=40, pady=(0, 30))

        if self.idx > 0:
            tk.Button(nav, text="← Назад", font=self.f_opt, bg=CARD, fg=FG,
                      relief="flat", padx=24, pady=10, cursor="hand2",
                      activebackground=SEL, activeforeground=FG,
                      command=self._go_prev).pack(side="left")

        answered = sum(1 for a in self.answers.values()
                       if a.get("selected") not in (None, ""))
        tk.Label(nav, text="Отвечено: %d / %d" % (answered, len(self.questions)),
                 font=self.f_small, bg=BG, fg=MUTED).pack(side="left", padx=20)

        is_last = self.idx == len(self.questions) - 1
        nxt_text = "Завершить тест ✓" if is_last else "Далее →"
        nxt_color = GOOD if is_last else ACCENT
        tk.Button(nav, text=nxt_text, font=self.f_h, bg=nxt_color, fg="white",
                  relief="flat", padx=34, pady=10, cursor="hand2",
                  activebackground="#2fae76" if is_last else "#4a76e0",
                  activeforeground="white",
                  command=self._go_next).pack(side="right")

    def _save_current(self):
        q = self.questions[self.idx]
        sel = self.answer_var.get().strip()
        correct = self._check(q, sel)
        self.answers[q["id"]] = {"selected": sel if sel != "" else None,
                                 "correct": correct}

    def _check(self, q, sel):
        if sel in (None, ""):
            return False
        if q.get("type") == "numeric":
            try:
                return abs(float(sel.replace(",", ".")) -
                           float(str(q["correct"][0]))) < 1e-6
            except ValueError:
                return False
        return sel in set(q.get("correct", []))

    def _go_prev(self):
        self._save_current()
        if self.idx > 0:
            self.idx -= 1
            self.show_question()

    def _go_next(self):
        self._save_current()
        if self.idx == len(self.questions) - 1:
            self._confirm_finish()
        else:
            self.idx += 1
            self.show_question()

    def _confirm_finish(self):
        # Оверлей ВНУТРИ главного окна, а не отдельный Toplevel: цикл
        # _reassert_topmost каждые 1.5 с поднимает полноэкранный root наверх и
        # перекрыл бы отдельное окно диалога — пользователь не успевал нажать
        # «Завершить». Оверлей — часть root, поднимается вместе с ним.
        overlay = tk.Frame(self.root, bg="#05070f")
        overlay.place(relx=0, rely=0, relwidth=1, relheight=1)
        overlay.lift()

        card = tk.Frame(overlay, bg=CARD)
        card.place(relx=0.5, rely=0.5, anchor="center")

        unanswered = sum(1 for q in self.questions
                         if self.answers.get(q["id"], {}).get("selected") in (None, ""))
        msg = "Завершить тест и сохранить результат?"
        if unanswered:
            msg += "\n\nБез ответа: %d вопрос(ов) — они пойдут как неверные." % unanswered
        tk.Label(card, text=msg, font=self.f_opt, bg=CARD, fg=FG,
                 wraplength=460, justify="center").pack(pady=(34, 20), padx=40)
        br = tk.Frame(card, bg=CARD)
        br.pack(pady=(0, 30))
        tk.Button(br, text="Отмена", font=self.f_opt, bg="#33384f", fg=FG,
                  relief="flat", padx=26, pady=9, cursor="hand2",
                  command=overlay.destroy).pack(side="left", padx=10)
        tk.Button(br, text="Завершить", font=self.f_opt, bg=GOOD, fg="white",
                  relief="flat", padx=26, pady=9, cursor="hand2",
                  command=lambda: (overlay.destroy(), self.finish(auto=False))
                  ).pack(side="left", padx=10)

    # --- завершение / результат --------------------------------------------

    def finish(self, auto=False):
        if self.finished:
            return
        if not auto:
            # текущий ответ уже сохранён в _go_next; при авто — сохраняем то, что видно
            pass
        else:
            try:
                self._save_current()
            except Exception:
                pass
        self.finished = True
        self.guard.release()
        self.root.attributes("-topmost", False)

        result, out_path, err = self._write_results(auto)
        self._show_summary(result, out_path, err, auto)

    def _build_result(self, auto):
        end_dt = datetime.datetime.now()
        duration = int((end_dt - self.start_dt).total_seconds())

        per_topic = {}
        details = []
        total_correct = 0
        for q in self.questions:
            a = self.answers.get(q["id"], {"selected": None, "correct": False})
            ok = bool(a.get("correct"))
            total_correct += 1 if ok else 0
            tid = q.get("topic", "?")
            per_topic.setdefault(tid, {"correct": 0, "total": 0})
            per_topic[tid]["total"] += 1
            per_topic[tid]["correct"] += 1 if ok else 0
            details.append({
                "id": q["id"],
                "topic": tid,
                "topic_name": self.topics.get(tid, tid),
                "difficulty": q.get("difficulty"),
                "type": q.get("type"),
                "question": q["question"],
                "selected": a.get("selected"),
                "correct_answer": q.get("correct"),
                "is_correct": ok,
                "explanation": q.get("explanation", ""),
                "resources": q.get("resources", []),
            })

        topics_summary = []
        for tid, v in per_topic.items():
            pct = round(100.0 * v["correct"] / v["total"], 1) if v["total"] else 0.0
            topics_summary.append({
                "topic": tid,
                "topic_name": self.topics.get(tid, tid),
                "correct": v["correct"],
                "total": v["total"],
                "percent": pct,
            })
        topics_summary.sort(key=lambda x: x["percent"])

        total_q = len(self.questions)
        return {
            "participant": self.participant,
            "started_at": self.start_dt.isoformat(timespec="seconds"),
            "finished_at": end_dt.isoformat(timespec="seconds"),
            "duration_seconds": duration,
            "auto_submitted_on_timeout": auto,
            "test_title": self.meta.get("title", ""),
            "test_version": self.meta.get("version", ""),
            "score": {
                "correct": total_correct,
                "total": total_q,
                "percent": round(100.0 * total_correct / total_q, 1) if total_q else 0.0,
            },
            "by_topic": topics_summary,
            "anti_cheat": {
                "window_focus_losses": self.focus_losses,
                "blocked_hotkey_attempts": self.guard.blocked_attempts,
            },
            "answers": details,
        }

    def _write_results(self, auto):
        result = self._build_result(auto)
        safe = "".join(c if c.isalnum() or c in " _-" else "_"
                       for c in self.participant).strip().replace(" ", "_")
        stamp = self.start_dt.strftime("%Y-%m-%d_%H-%M")
        fname = "results_%s_%s.json" % (safe or "anon", stamp)
        out_path = os.path.join(app_dir(), fname)
        err = None
        try:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=2)
        except Exception as e:  # запись рядом с exe не удалась — пишем в домашний
            err = str(e)
            try:
                out_path = os.path.join(os.path.expanduser("~"), fname)
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(result, f, ensure_ascii=False, indent=2)
                err = "Не удалось записать рядом с приложением (%s). Сохранено в: %s" % (e, out_path)
            except Exception as e2:
                err = "Не удалось сохранить результат: %s / %s" % (e, e2)
                out_path = None
        return result, out_path, err

    def _show_summary(self, result, out_path, err, auto):
        self._clear()
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=60, pady=30)

        head = "Тест завершён"
        if auto:
            head += " (время вышло)"
        tk.Label(wrap, text=head, font=self.f_title, bg=BG, fg=FG).pack(pady=(10, 4))

        sc = result["score"]
        tk.Label(wrap, text="Участник: %s     Результат: %d / %d  (%.1f%%)     Время: %s"
                 % (result["participant"], sc["correct"], sc["total"], sc["percent"],
                    self._fmt_dur(result["duration_seconds"])),
                 font=self.f_h, bg=BG, fg=ACCENT).pack(pady=(0, 16))

        # Уведомление о сохранённом файле — акцентно
        if out_path:
            note = ("✓ Результаты сохранены в файл рядом с приложением:\n%s"
                    % out_path)
            fg = GOOD
            box_bg = "#14261d"
        else:
            note = "⚠ " + (err or "Результат не удалось сохранить.")
            fg = BAD
            box_bg = "#2b1414"
        if err and out_path:
            note += "\n(%s)" % err
        tk.Label(wrap, text=note, font=self.f_opt, bg=box_bg, fg=fg,
                 justify="center", wraplength=1100, padx=24, pady=16).pack(
            fill="x", pady=(0, 18))

        # Разбивка по темам (карта пробелов)
        tk.Label(wrap, text="Результат по темам (снизу — самые слабые):",
                 font=self.f_h, bg=BG, fg=FG).pack(anchor="w", pady=(6, 8))
        grid = tk.Frame(wrap, bg=BG)
        grid.pack(fill="x")
        for t in result["by_topic"]:
            rowf = tk.Frame(grid, bg=BG)
            rowf.pack(fill="x", pady=3)
            tk.Label(rowf, text=t["topic_name"], font=self.f_opt, bg=BG, fg=FG,
                     width=32, anchor="w").pack(side="left")
            track = tk.Frame(rowf, bg="#2a2f4a", height=18, width=400)
            track.pack(side="left", padx=12)
            track.pack_propagate(False)
            col = GOOD if t["percent"] >= 70 else (ACCENT if t["percent"] >= 40 else BAD)
            fillf = tk.Frame(track, bg=col, height=18)
            fillf.place(relwidth=max(t["percent"], 1) / 100.0, relheight=1)
            tk.Label(rowf, text="%d/%d  (%.0f%%)" % (t["correct"], t["total"], t["percent"]),
                     font=self.f_small, bg=BG, fg=MUTED).pack(side="left", padx=8)

        ac = result["anti_cheat"]
        tk.Label(wrap, text="Антисписывание: потерь фокуса окна — %d, заблокировано горячих клавиш — %d"
                 % (ac["window_focus_losses"], ac["blocked_hotkey_attempts"]),
                 font=self.f_small, bg=BG, fg=MUTED).pack(anchor="w", pady=(18, 4))

        tk.Button(wrap, text="Выход", font=self.f_h, bg=CARD, fg=FG, relief="flat",
                  padx=40, pady=12, cursor="hand2", activebackground=SEL,
                  activeforeground=FG, command=self._exit).pack(pady=(20, 6))

    @staticmethod
    def _fmt_dur(sec):
        m, s = divmod(int(sec), 60)
        return "%d мин %02d сек" % (m, s)

    def _exit(self):
        try:
            self.guard.release()
        except Exception:
            pass
        self.root.destroy()


def main():
    try:
        data, source = load_questions()
    except Exception as e:
        root = tk.Tk()
        root.withdraw()
        from tkinter import messagebox
        messagebox.showerror("Ошибка", "Не удалось загрузить вопросы:\n%s" % e)
        root.destroy()
        return
    root = tk.Tk()
    TestApp(root, data, source)
    root.mainloop()


if __name__ == "__main__":
    main()
