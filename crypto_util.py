# -*- coding: utf-8 -*-
"""
Общий модуль криптографии для тест-приложения и админ-приложения.

Без внешних зависимостей — только стандартная библиотека (hashlib, hmac, os).
Схема: потоковый шифр на базе SHA-256 в режиме счётчика (CTR) + HMAC-SHA256
для контроля целостности (encrypt-then-MAC).

Назначение:
  * Шифрование банка вопросов, вшиваемого внутрь exe (защита от простой
    распаковки PyInstaller и `strings`).
  * Хеширование/проверка пароля администратора (PBKDF2-HMAC-SHA256).
  * Подпись файла состояния попыток (HMAC), чтобы правку счётчика было видно.

ВАЖНО про модель угроз: ключ расшифровки вопросов вшивается в тот же exe, что и
шифртекст, поэтому это защита от рядового пользователя, а не от подготовленного
реверс-инженера. Это осознанный компромисс (см. ТЗ).
"""

import os
import hmac
import struct
import hashlib
import base64

# Константа приложения. Смешивается с per-build соль, из смеси выводится ключ.
# Меняете её — старые сборки/файлы состояния перестанут читаться.
APP_SECRET = b"DroneTest::v2::a7f3c1e9d84b26f0::exam-kiosk"

_KDF_ITERS = 120_000


# ---------------------------------------------------------------------------
# Вывод ключей
# ---------------------------------------------------------------------------

def derive_key(salt: bytes, extra: bytes = b"") -> bytes:
    """Ключ для шифрования вопросов: PBKDF2(APP_SECRET + extra, salt)."""
    return hashlib.pbkdf2_hmac("sha256", APP_SECRET + extra, salt, _KDF_ITERS, 32)


def new_salt(n: int = 16) -> bytes:
    return os.urandom(n)


# ---------------------------------------------------------------------------
# Пароли администратора
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: bytes = None) -> dict:
    """Возвращает {'salt': b64, 'hash': b64} для хранения в сборке."""
    if salt is None:
        salt = new_salt(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _KDF_ITERS, 32)
    return {"salt": b64(salt), "hash": b64(dk)}


def verify_password(password: str, stored: dict) -> bool:
    if not stored:
        return False
    try:
        salt = unb64(stored["salt"])
        expected = unb64(stored["hash"])
    except Exception:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _KDF_ITERS, 32)
    return hmac.compare_digest(dk, expected)


# ---------------------------------------------------------------------------
# Потоковый шифр (SHA-256 CTR) + HMAC
# ---------------------------------------------------------------------------

def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + struct.pack(">Q", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """nonce(16) || ciphertext || tag(32). tag = HMAC(key, nonce||ciphertext)."""
    nonce = os.urandom(16)
    ks = _keystream(key, nonce, len(plaintext))
    ct = bytes(p ^ k for p, k in zip(plaintext, ks))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return nonce + ct + tag


def decrypt(blob: bytes, key: bytes) -> bytes:
    if len(blob) < 16 + 32:
        raise ValueError("Повреждённые данные (слишком короткие).")
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Проверка целостности не пройдена (данные изменены).")
    ks = _keystream(key, nonce, len(ct))
    return bytes(c ^ k for c, k in zip(ct, ks))


# ---------------------------------------------------------------------------
# HMAC для файла состояния попыток
# ---------------------------------------------------------------------------

def state_mac(payload: bytes) -> str:
    """Короткая подпись состояния попыток на константе приложения."""
    return b64(hmac.new(APP_SECRET, payload, hashlib.sha256).digest())


def state_mac_ok(payload: bytes, mac: str) -> bool:
    try:
        return hmac.compare_digest(state_mac(payload), mac)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# base64-хелперы
# ---------------------------------------------------------------------------

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))
