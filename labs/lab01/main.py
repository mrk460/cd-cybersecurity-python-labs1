"""Головний модуль запуску Лабораторної роботи №1."""

import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from labs.lab01.task1 import run_task1
from labs.lab01.task2 import run_task2
from labs.lab01.task3 import run_task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main() -> None:
    """Точка входу для виконання всіх трьох завдань."""
    print(
        f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME} | "
        f"Варіант: {VARIANT_NUMBER}\n"
    )

    # Запуск Завдання 1
    run_task1()

    print("\n")
    # Запуск Завдання 2
    run_task2()

    print("\n")
    # Запуск Завдання 3
    # Персональна сіль формується всередині task3 з VARIANT_NUMBER
    run_task3()


if __name__ == "__main__":
    main()
