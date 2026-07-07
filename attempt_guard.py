# -*- coding: utf-8 -*-
"""
Учёт попыток прохождения теста на данном ПК.

Требования (см. ТЗ):
  * Один счётчик на ПК, число попыток берётся из настроек теста (max_attempts).
  * Попытка списывается в МОМЕНТ начала теста.
  * Перезагрузка ПК во время активного теста «сжигает» начатую попытку и
    фиксируется в результирующем JSON (как прерванная).
  * Счётчик хранится в двух местах (скрытый файл + реестр Windows), подписан
    HMAC — удаление/правка одного хранилища не сбрасывает счётчик.

Механика перезагрузки:
  При старте теста ставится флаг in_progress и запоминается «отпечаток загрузки»
  ОС (момент старта системы). Штатное завершение снимает флаг. Если при следующем
  запуске флаг всё ещё стоит — предыдущая попытка была прервана; по разнице
  отпечатка загрузки определяем причину (перезагрузка ПК либо аварийное закрытие).
  Попытка при этом уже списана на старте и НЕ возвращается.
"""

import os
import json
import time
import ctypes
import datetime

import crypto_util as cu

try:
    import winreg
except ImportError:  # не-Windows (для локальной отладки логики)
    winreg = None

_REG_PATH = r"Software\DroneTest"
_BOOT_TOLERANCE_SEC = 120  # разброс отпечатка загрузки в пределах одной сессии ОС


# ---------------------------------------------------------------------------
# Отпечаток загрузки ОС (меняется при каждой перезагрузке)
# ---------------------------------------------------------------------------

def _boot_epoch() -> float:
    """Приблизительный момент старта ОС (unix-время). Стабилен в пределах сессии,
    меняется после перезагрузки."""
    try:
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetTickCount64.restype = ctypes.c_ulonglong
        uptime_sec = kernel32.GetTickCount64() / 1000.0
        return time.time() - uptime_sec
    except Exception:
        return 0.0


def _same_boot(a: float, b: float) -> bool:
    return abs(a - b) <= _BOOT_TOLERANCE_SEC


# ---------------------------------------------------------------------------
# Пути хранилищ
# ---------------------------------------------------------------------------

def _machine_dir() -> str:
    base = os.environ.get("PROGRAMDATA") or os.environ.get("APPDATA") \
        or os.path.expanduser("~")
    d = os.path.join(base, "DroneTest")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return d


def _hide(path: str):
    try:
        ctypes.windll.kernel32.SetFileAttributesW(path, 0x02)  # FILE_ATTRIBUTE_HIDDEN
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Сериализация подписанного состояния
# ---------------------------------------------------------------------------

def _pack(state: dict) -> str:
    body = json.dumps(state, ensure_ascii=False, sort_keys=True)
    return json.dumps({"d": body, "m": cu.state_mac(body.encode("utf-8"))},
                      ensure_ascii=False)


def _unpack(raw: str):
    """Возвращает dict состояния или None (если подпись не сошлась / мусор)."""
    try:
        wrap = json.loads(raw)
        body = wrap["d"]
        if not cu.state_mac_ok(body.encode("utf-8"), wrap["m"]):
            return None
        return json.loads(body)
    except Exception:
        return None


class AttemptGuard:
    def __init__(self, app_id: str, max_attempts: int):
        self.app_id = app_id or "default"
        self.max = max(1, int(max_attempts or 3))
        self._file = os.path.join(_machine_dir(), "state_%s.dat" % self.app_id)
        self._progress = os.path.join(_machine_dir(), "progress_%s.dat" % self.app_id)
        self.state = self._load()

    # --- низкоуровневое чтение/запись хранилищ ---------------------------

    def _read_file(self):
        try:
            with open(self._file, "r", encoding="utf-8") as f:
                return _unpack(f.read())
        except Exception:
            return None

    def _read_reg(self):
        if winreg is None:
            return None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_PATH) as k:
                raw, _ = winreg.QueryValueEx(k, self.app_id)
            return _unpack(raw)
        except Exception:
            return None

    def _write_file(self, packed: str):
        try:
            with open(self._file, "w", encoding="utf-8") as f:
                f.write(packed)
            _hide(self._file)
        except Exception:
            pass

    def _write_reg(self, packed: str):
        if winreg is None:
            return
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _REG_PATH) as k:
                winreg.SetValueEx(k, self.app_id, 0, winreg.REG_SZ, packed)
        except Exception:
            pass

    # --- сведение двух хранилищ ------------------------------------------

    def _load(self) -> dict:
        f = self._read_file()
        r = self._read_reg()

        def used_of(store, present):
            # Хранилище отсутствует -> 0. Присутствует, но подпись битая
            # (store is None при наличии значения) -> считаем max (антиобход).
            if store is None:
                return self.max if present else 0
            return int(store.get("used", 0))

        file_present = os.path.exists(self._file)
        reg_present = self._read_reg_present()
        used = max(used_of(f, file_present), used_of(r, reg_present))
        used = min(used, self.max)

        # Флаг in_progress и связанные поля — из того хранилища, что его держит.
        src = None
        for store in (f, r):
            if store and store.get("in_progress"):
                src = store
                break
        state = {
            "app_id": self.app_id,
            "max": self.max,
            "used": used,
            "in_progress": bool(src),
            "boot": (src or {}).get("boot", 0.0),
            "updated": (src or f or r or {}).get("updated"),
        }
        return state

    def _read_reg_present(self) -> bool:
        if winreg is None:
            return False
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_PATH) as k:
                winreg.QueryValueEx(k, self.app_id)
            return True
        except Exception:
            return False

    def _persist(self):
        self.state["updated"] = datetime.datetime.now().isoformat(timespec="seconds")
        packed = _pack(self.state)
        self._write_file(packed)
        self._write_reg(packed)

    # --- публичный интерфейс --------------------------------------------

    @property
    def used(self) -> int:
        return int(self.state.get("used", 0))

    @property
    def locked(self) -> bool:
        return self.used >= self.max

    def remaining(self) -> int:
        return max(0, self.max - self.used)

    def pending_interrupted(self):
        """Если предыдущая попытка не была штатно завершена — вернуть
        (session_dict|None, reason_str). Иначе (None, None)."""
        if not self.state.get("in_progress"):
            return None, None
        reason = ("Перезагрузка ПК во время теста"
                  if not _same_boot(self.state.get("boot", 0.0), _boot_epoch())
                  else "Аварийное закрытие приложения во время теста")
        session = self._read_progress()
        return session, reason

    def clear_interrupted(self):
        """Снять флаг незавершённой попытки (попытка уже списана на старте)."""
        self.state["in_progress"] = False
        self._persist()
        self._delete_progress()

    def begin_attempt(self, session: dict):
        """Списать попытку и открыть сессию. Бросает RuntimeError, если попыток нет."""
        if self.remaining() <= 0:
            raise RuntimeError("Попытки исчерпаны.")
        self.state["used"] = self.used + 1
        self.state["in_progress"] = True
        self.state["boot"] = _boot_epoch()
        self._persist()
        self.save_progress(session)

    def save_progress(self, session: dict):
        """Сохранить снимок прогресса (для восстановления при прерывании)."""
        try:
            with open(self._progress, "w", encoding="utf-8") as f:
                json.dump(session, f, ensure_ascii=False)
            _hide(self._progress)
        except Exception:
            pass

    def _read_progress(self):
        try:
            with open(self._progress, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _delete_progress(self):
        try:
            os.remove(self._progress)
        except Exception:
            pass

    def end_attempt(self):
        """Штатное завершение теста — снять флаг."""
        self.state["in_progress"] = False
        self._persist()
        self._delete_progress()

    def reset(self):
        """Полный сброс попыток на этом ПК (после проверки пароля админа выше)."""
        self.state["used"] = 0
        self.state["in_progress"] = False
        self.state["boot"] = 0.0
        self._persist()
        self._delete_progress()
