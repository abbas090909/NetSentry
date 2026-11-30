from scanner.scanner import validate_target

tests = [
    ("Private host", "192.168.100.87", True),
    ("Private /24", "192.168.100.0/24", True),
    ("Loopback", "127.0.0.1", True),
    ("Private /25", "192.168.100.0/25", True),
    ("Public IP", "8.8.8.8", False),
    ("IPv6", "2001:4860:4860::8888", False),
    ("Oversized /23", "192.168.100.0/23", False),
    ("Invalid IP", "999.999.1.1", False),
    ("Documentation range", "192.0.2.10", False),
    ("Link-local", "169.254.1.1", False),
]

passed = 0

print("\nNETSENTRY TARGET VALIDATION TESTS")
print("=" * 55)

for name, target, expected in tests:
    try:
        result = validate_target(target)
        actual = True
        detail = result
    except ValueError as error:
        actual = False
        detail = str(error)

    status = "PASS" if actual == expected else "FAIL"

    if actual == expected:
        passed += 1

    print(f"{status} | {name} | {target} | {detail}")

print("=" * 55)
print(f"RESULT: {passed}/{len(tests)} PASSED")
