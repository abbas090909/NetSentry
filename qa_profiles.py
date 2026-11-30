from scanner.scanner import SCAN_PROFILES

checks = {
    "quick": ["-sT", "--top-ports 100", "-T3", "--reason"],
    "standard": ["-sT", "-sV", "--version-intensity 7", "--top-ports 100", "--script smb-protocols,smb2-security-mode"],
    "comprehensive": ["-sT", "-sV", "-O", "--osscan-limit", "--version-intensity 9", "--top-ports 1000", "--script smb-protocols,smb2-security-mode"]
}

passed = 0

print("\nNETSENTRY SCAN PROFILE TESTS")
print("=" * 55)

for profile, required_flags in checks.items():
    config = SCAN_PROFILES.get(profile, {})
    arguments = config.get("arguments", "")

    missing = [flag for flag in required_flags if flag not in arguments]

    if not missing:
        passed += 1
        print(f"PASS | {profile.upper()} | All required flags present")
    else:
        print(f"FAIL | {profile.upper()} | Missing: {missing}")

print("=" * 55)
print(f"RESULT: {passed}/{len(checks)} PASSED")
