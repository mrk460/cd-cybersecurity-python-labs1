"""Завдання 2: Система контролю доступу (Fail-Secure)."""

USERS = {
    "sysadmin02": {
        "role": "system_admin",
        "clearance": 4,
        "department": "Infrastructure",
        "active": True,
    },
    "analyst234": {
        "role": "security_analyst",
        "clearance": 3,
        "department": "SOC",
        "active": True,
    },
    "developer567": {
        "role": "developer",
        "clearance": 2,
        "department": "Development",
        "active": True,
    },
    "intern890": {
        "role": "intern",
        "clearance": 1,
        "department": "HR",
        "active": True,
    },
    "external123": {
        "role": "external",
        "clearance": 1,
        "department": "Vendor",
        "active": False,
    },
}

RESOURCES = [
    ("prod_database", 4),
    ("dev_environment", 2),
    ("documentation", 1),
    ("source_code", 3),
    ("server_configs", 4),
    ("test_data", 2),
    ("compliance_docs", 3),
    ("system_logs", 4),
    ("project_files", 2),
    ("public_wiki", 1),
]

SECURITY_LEVELS = ("Open", "Internal", "Restricted", "Top Secret")
BLOCKED_USERS = {"external123", "old_account", "test_user"}


def check_access(
    user: str,
    resource: str,
    users: dict,
    resources: list,
    blocked: set,
) -> str:
    """Перевіряє доступ суб'єкта до об'єкта за політикою безпеки."""
    if user not in users:
        return "DENY (User not found)"

    if user in blocked:
        return "DENY (User is blocked)"

    user_info = users[user]
    if not user_info.get("active", False):
        return "DENY (Account inactive)"

    res_dict = dict(resources)
    if resource not in res_dict:
        return "DENY (Resource not found)"

    res_clearance = res_dict[resource]
    if user_info["clearance"] >= res_clearance:
        return "ALLOW"

    return "DENY (Insufficient clearance)"


def print_resources(resources: list, levels: tuple) -> None:
    """Виводить ресурси з текстовою назвою рівня безпеки."""
    print(f"{'Ресурс':<20} | {'Рівень':<6} | {'Назва рівня':<15}")
    print("-" * 60)
    for res_name, level in resources:
        # Рівні 1..4 відповідають індексам 0..3 кортежу security_levels
        level_name = levels[level - 1]
        print(f"{res_name:<20} | {level:<6} | {level_name:<15}")
    print("-" * 60)


def run_task2() -> None:
    """Виконує аудит доступу для списку користувачів та ресурсів."""
    print("=" * 60)
    print(" АУДИТ СИСТЕМИ КОНТРОЛЮ ДОСТУПУ (ЗАВДАННЯ 2)")
    print("=" * 60)

    print("\nРесурси системи:")
    print_resources(RESOURCES, SECURITY_LEVELS)

    print("\nРезультати перевірки доступу:")
    for user in list(USERS.keys()) + ["unknown_user"]:
        for res_name, _ in RESOURCES:
            decision = check_access(
                user, res_name, USERS, RESOURCES, BLOCKED_USERS
            )
            print(f"user={user:<15} resource={res_name:<18} -> {decision}")


if __name__ == "__main__":
    run_task2()
