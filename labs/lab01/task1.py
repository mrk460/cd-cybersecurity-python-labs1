"""Завдання 1: Комплексний аналізатор надійності паролів."""

import os
import random
import string
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

PASSWORDS = [
    "Hello123!",
    "simple",
    "CompL3x@Pass",
    "password",
    "Str0ng#2023",
    "weak",
    "MySecur3!",
    "12345",
    "Advanced@1",
    "basic",
    "Basicall11",  # додано на вимогу викладача
]

CRITERIA = {
    "min_length": 10,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN = {"password", "simple", "weak", "basic", "12345", "hello"}


def evaluate_password_strength(
    password: str, criteria: dict, forbidden: set, all_passwords: list
) -> str:
    """Оцінює рівень надійності пароля за встановленими критеріями."""
    min_len = criteria.get("min_length", 10)

    if password in forbidden or len(password) < min_len:
        return "Заборонений"

    has_digit = any(c.isdigit() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_special = any(c in string.punctuation for c in password)

    # Усі критерії безпеки з варіанту: довжина, цифра, велика літера,
    # спеціальний символ (перевіряються лише ті, що увімкнені)
    all_criteria_met = (
        len(password) >= min_len
        and (has_digit or not criteria.get("require_digits"))
        and (has_upper or not criteria.get("require_upper"))
        and (has_special or not criteria.get("require_special"))
    )

    if (
        all_criteria_met
        and len(password) >= min_len + 4
        and all_passwords.count(password) == 1
    ):
        return "Дуже сильний"

    if all_criteria_met and len(password) < min_len + 4:
        return "Сильний"

    groups_count = sum([has_digit, has_upper, has_lower, has_special])
    if len(password) >= min_len and groups_count >= 2:
        return "Середній"

    if groups_count >= 1:
        return "Слабкий"

    return "Заборонений"


def run_task1() -> None:
    """Запускає аналіз паролів та виводить звіт у вигляді таблиці."""
    full_passwords = PASSWORDS.copy()

    random.seed(42)
    duplicate_indices = [
        random.randint(0, len(PASSWORDS) - 1) for _ in range(3)
    ]
    for idx in duplicate_indices:
        full_passwords.append(PASSWORDS[idx])

    print("=" * 60)
    print(" РЕЗУЛЬТАТИ ОЦІНКИ НАДІЙНОСТІ ПАРОЛІВ (ЗАВДАННЯ 1)")
    print(f" {STUDENT_NAME}, {GROUP_NAME}, варіант {VARIANT_NUMBER}")
    print("=" * 60)
    print(f"Дублікати (випадкові індекси): {duplicate_indices}")
    print(f"{'Пароль':<20} | {'Довжина':<8} | {'Статус':<15}")
    print("-" * 60)

    for pwd in full_passwords:
        status = evaluate_password_strength(
            pwd, CRITERIA, FORBIDDEN, full_passwords
        )
        print(f"{pwd:<20} | {len(pwd):<8} | {status:<15}")
    print("-" * 60)


if __name__ == "__main__":
    run_task1()
