"""Завдання 3: Хешування (sha3_224), CSV-база та JSON-логування."""

import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from functools import wraps

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import VARIANT_NUMBER

CSV_PATH = os.path.join(os.path.dirname(__file__), "data", "users.csv")
LOG_PATH = os.path.join(os.path.dirname(__file__), "data", "log.json")

ALGO = "sha3_224"
MIN_LEN = 10

# Персональна сіль: номер варіанту, доповнений зліва нулями до 5 символів
SALT = str(VARIANT_NUMBER).zfill(5)

USERS_TO_REGISTER = (
    ("admin_alex", "SafePassword#2026"),
    ("analyst_olha", "SOC_Master#Key1"),
    ("dev_dmitro", "SecureCoding#99"),
    ("qa_taras", "TestingPlatform_10"),
    ("hr_olena", "InternalHRPortal#"),
    ("audit_serhii", "AuditCompliance!2026"),
    ("lead_dev", "Architecture_2026"),
    ("operator_anna", "MonitoringCenter#1"),
    ("guest_client", "TemporaryAccess#22"),
    ("intern_bohdan", "short"),
)


class ValidationError(Exception):
    """Помилка валідації довжини пароля."""


def log_event(func):
    """Декоратор логування спроб автентифікації у JSON (без бази хешів)."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "unknown")
        result_status = "failure"
        try:
            res = func(*args, **kwargs)
            if res:
                result_status = "success"
            return res
        finally:
            # Виключаємо базу користувачів з хешами з логу
            filtered_args = [
                arg
                for arg in args
                if not (
                    isinstance(arg, list)
                    and arg
                    and isinstance(arg[0], (list, tuple))
                )
            ]
            filtered_kwargs = {
                k: v
                for k, v in kwargs.items()
                if not (
                    isinstance(v, list)
                    and v
                    and isinstance(v[0], (list, tuple))
                )
            }

            # Пароль у відкритому вигляді в лог не записуємо
            if len(filtered_args) > 1:
                filtered_args[1] = "***"
            if "password" in filtered_kwargs:
                filtered_kwargs["password"] = "***"

            log_entry = {
                "event": "login",
                "user": username,
                "result": result_status,
                "timestamp": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "args": filtered_args,
                "kwargs": filtered_kwargs,
            }
            try:
                os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
                history = []
                if os.path.exists(LOG_PATH):
                    with open(LOG_PATH, "r", encoding="utf-8") as jf:
                        try:
                            history = json.load(jf)
                        except json.JSONDecodeError:
                            history = []
                history.append(log_entry)
                with open(LOG_PATH, "w", encoding="utf-8") as jf:
                    json.dump(history, jf, indent=4, ensure_ascii=False)
            except (OSError, PermissionError) as err:
                print(f"[Помилка логування]: {err}")

    return wrapper


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повертає sha3_224-хеш від конкатенації пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми")
    if len(password) < MIN_LEN:
        raise ValidationError(
            f"Пароль менший за мінімальну довжину ({MIN_LEN})"
        )

    hasher = hashlib.new(ALGO)
    hasher.update((password + salt).encode("utf-8"))
    return hasher.hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створює запис користувача з хешем пароля (персональна сіль)."""
    hash_value = generate_hash(password, salt=SALT)
    return (username, hash_value)


def create_users(users_list: tuple) -> None:
    """Записує користувачів у CSV-базу у форматі логін,хеш_пароля."""
    # Папка data створюється автоматично
    os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
    with open(CSV_PATH, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["username", "password_hash"])
        for uname, pwd in users_list:
            try:
                writer.writerow(create_user(uname, pwd))
            except ValidationError as e:
                print(f"[ValidationError] {uname}: {e}")
            except ValueError as e:
                print(f"[ValueError] {uname}: {e}")


def load_users_db() -> list[tuple[str, str]]:
    """Зчитує вміст CSV-файлу у список users_db."""
    db = []
    with open(CSV_PATH, "r", encoding="utf-8") as csvfile:
        reader = csv.reader(csvfile)
        next(reader, None)  # пропускаємо заголовок
        for row in reader:
            if row:
                db.append((row[0], row[1]))
    return db


def print_users_db(users_db: list) -> None:
    """Виводить базу користувачів у вигляді таблиці."""
    print(f"{'№':<3} | {'Логін':<15} | {'Хеш пароля (sha3_224)':<56}")
    print("-" * 80)
    for i, (uname, pwd_hash) in enumerate(users_db, start=1):
        print(f"{i:<3} | {uname:<15} | {pwd_hash:<56}")
    print("-" * 80)


@log_event
def login(username: str, password: str) -> bool:
    """Перевіряє логін і пароль за хешем із CSV-бази."""
    if not username or not password:
        raise ValueError("Логін або пароль не можуть бути порожніми")

    users_db = load_users_db()
    try:
        current_hash = generate_hash(password, salt=SALT)
    except ValidationError:
        return False

    for db_user, db_hash in users_db:
        if db_user == username:
            return db_hash == current_hash
    return False


def main() -> None:
    """Реєстрація користувачів, читання бази та перевірка входу."""
    print("=" * 80)
    print(" РЕЄСТРАЦІЯ ТА АВТЕНТИФІКАЦІЯ (ЗАВДАННЯ 3)")
    print(f" Алгоритм: {ALGO} | Мін. довжина: {MIN_LEN} | Сіль: {SALT}")
    print("=" * 80)

    try:
        print("\nРеєстрація користувачів:")
        create_users(USERS_TO_REGISTER)

        users_db = load_users_db()
        print("\nБаза даних users.csv:")
        print_users_db(users_db)

        print("\nТестування функції login():")
        tests = (
            ("admin_alex", "SafePassword#2026", "правильний пароль"),
            ("admin_alex", "WrongPassword_000", "неправильний пароль"),
            ("unknown_user", "SomePassword#1", "неіснуючий користувач"),
            ("admin_alex", "", "порожній пароль"),
        )
        for uname, pwd, note in tests:
            try:
                result = login(uname, pwd)
                print(f"login({uname!r}) [{note}] -> {result}")
            except ValueError as e:
                print(f"login({uname!r}) [{note}] -> ValueError: {e}")
    except FileNotFoundError as e:
        print(f"[FileNotFoundError] Файл не знайдено: {e}")
    except PermissionError as e:
        print(f"[PermissionError] Немає доступу до файлу: {e}")
    except IOError as e:
        print(f"[IOError] Помилка роботи з файлом: {e}")
    except ValidationError as e:
        print(f"[ValidationError] {e}")
    except ValueError as e:
        print(f"[ValueError] {e}")


def run_task3() -> None:
    """Запускає Завдання 3 (використовується з labs/lab01/main.py)."""
    main()


if __name__ == "__main__":
    main()
