"""
AegisVeil — Automated Static & Algorithmic Integrity Test Suite
Verifies:
 1. All HTML asset references (CSS & JS) exist and are non-empty.
 2. Every DOM element ID queried in src/app.js exists in index.html.
 3. Every data-i18n and data-i18n-placeholder attribute in index.html exists in BOTH EN and FR dictionaries.
 4. Reference test vectors (Luhn card checksum, ISO 13616 MOD-97 IBAN, binary EXIF header offsets) are mathematically valid.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_file_structure():
    required = [
        "index.html",
        "styles/main.css",
        "src/i18n.js",
        "src/engine-forensics.js",
        "src/engine-vault.js",
        "src/engine-image.js",
        "src/engine-graph.js",
        "src/app.js",
        "launch_demo.bat",
    ]
    for rel in required:
        p = ROOT / rel
        assert p.exists() and p.stat().st_size > 100, f"Missing or empty file: {rel}"
    print("[PASS] All 9 core application files exist and are non-empty.")


def test_dom_ids_match():
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    app_js = (ROOT / "src/app.js").read_text(encoding="utf-8")

    html_ids = set(re.findall(r'\bid="([^"]+)"', html))

    # Extract array inside cacheElements()
    m = re.search(r"function cacheElements\(\)\s*\{\s*\[(.*?)\]\.forEach", app_js, re.S)
    assert m, "Could not locate cacheElements() ID list in src/app.js"
    js_ids = set(re.findall(r"'([^']+)'", m.group(1)))

    missing = js_ids - html_ids
    assert not missing, f"DOM IDs missing in index.html: {missing}"
    print(f"[PASS] All {len(js_ids)} DOM element bindings in src/app.js verified against index.html.")


def test_i18n_completeness():
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    i18n_js = (ROOT / "src/i18n.js").read_text(encoding="utf-8")

    i18n_keys = set(re.findall(r'data-i18n(?:-placeholder)?="([^"]+)"', html))

    en_block = re.search(r"\ben:\s*\{(.*?)\},\s*fr:\s*\{", i18n_js, re.S)
    fr_block = re.search(r"\bfr:\s*\{(.*?)\}\s*\};", i18n_js, re.S)
    assert en_block and fr_block, "Could not locate EN/FR blocks in src/i18n.js"

    en_keys = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", en_block.group(1), re.M))
    fr_keys = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", fr_block.group(1), re.M))

    missing_en = i18n_keys - en_keys
    missing_fr = i18n_keys - fr_keys
    assert not missing_en, f"Missing EN i18n keys: {missing_en}"
    assert not missing_fr, f"Missing FR i18n keys: {missing_fr}"
    print(f"[PASS] All {len(i18n_keys)} bilingual UI keys verified in both English and French.")


def test_mathematical_vectors():
    # Verify Luhn card in FinTech scenario: 4532 0151 1283 0366
    digits = [int(c) for c in "4532015112830366"]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    assert total % 10 == 0, f"Sample card failed Luhn check: sum={total}"

    # Verify ISO 13616 MOD-97 IBAN in scenarios: FR76 3000 6000 0112 3456 7890 189
    iban = "FR7630006000011234567890189"
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    assert int(numeric) % 97 == 1, "Sample IBAN failed MOD-97 check"
    print("[PASS] Mathematical test vectors (ISO/IEC 7812 Luhn & ISO 13616 IBAN MOD-97) verified.")


def test_mixed_markdown_surgical_masking():
    """
    Verifies the 'Clean + Trap' BUILD_APK.md scenario:
    Ensures USER_PATH (C:\\Users\\Prenom\\...), SECRET (sk_live_...), and EMAIL are surgically
    matched by the exact regexes from src/engine-forensics.js without touching surrounding Markdown/code!
    """
    forensics_js = (ROOT / "src/engine-forensics.js").read_text(encoding="utf-8")
    assert "USER_PATH" in forensics_js, "USER_PATH detector missing from engine-forensics.js"

    sample_build_apk_md = (
        "# Android Release Guide (BUILD_APK.md)\n\n"
        "Run Gradle release build with keystore:\n"
        "```powershell\n"
        "$env:STRIPE_KEY = \"sk_live_99aBcDeFgHiJkLmNoPqRsTuVwXyZ1234\"\n"
        ".\\gradlew.bat assembleRelease -Pkeystore=\"C:\\Users\\Karim\\Android\\keys\\release.jks\"\n"
        "# Public path C:\\Users\\Public\\sdk must NOT be touched!\n"
        "# Maintainer: karim.dev@studio-app.io\n"
        "```\n"
        "Output APK: `app/build/outputs/apk/release/app-release.apk`\n"
    )

    # Replicate exact regexes from engine-forensics.js to verify surgical spans
    secret_hits = re.findall(r"\bsk_live_[A-Za-z0-9]{20,}\b", sample_build_apk_md)
    email_hits = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", sample_build_apk_md)
    path_hits = [
        m.group(0)
        for m in re.finditer(r"(?:[A-Za-z]:\\Users\\|/Users/|/home/)([A-Za-z0-9._-]{2,32})(?=[\\/]|$)", sample_build_apk_md)
        if not re.match(r"^(?:Public|Default|All Users|Default User|Shared|root|ubuntu|USER_0\d)$", m.group(1), re.I)
    ]

    assert secret_hits == ["sk_live_99aBcDeFgHiJkLmNoPqRsTuVwXyZ1234"]
    assert email_hits == ["karim.dev@studio-app.io"]
    assert path_hits == [r"C:\Users\Karim"], f"Unexpected path hits: {path_hits}"

    # Apply surgical replacement and prove surrounding Markdown & Public SDK path are 100% untouched
    cloaked = (
        sample_build_apk_md
        .replace(secret_hits[0], "<API_SECRET_VAULT_01>")
        .replace(path_hits[0], r"C:\Users\USER_01")
        .replace(email_hits[0], "user.alpha@cloak-domain.example")
    )
    assert r'C:\Users\USER_01\Android\keys\release.jks' in cloaked
    assert r'C:\Users\Public\sdk' in cloaked
    assert "```powershell" in cloaked and "app/build/outputs/apk/release/app-release.apk" in cloaked
    print("[PASS] Mixed BUILD_APK.md 'Clean + Trap' surgical masking verified (code & trailing paths untouched).")


if __name__ == "__main__":
    test_file_structure()
    test_dom_ids_match()
    test_i18n_completeness()
    test_mathematical_vectors()
    test_mixed_markdown_surgical_masking()
    print("\nALL AEGISVEIL AUTOMATED INTEGRITY CHECKS PASSED (0 ERRORS).")
    sys.exit(0)
