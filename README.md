# AegisVeil Studio v2.0 — Zero-Knowledge AI Privacy Firewall, Reversible Vault & Threat X-Ray

> **Dev Winter of Creativity Hackathon** — *Multidisciplinary Innovation bridging Cybersecurity & Digital Privacy, Responsible AI, FinTech/Healthcare Compliance, and Visual Forensics.*

![AegisVeil Studio v2.0 — Live Before / After Interception & Pseudonymization](docs/aegisveil-before-after.gif)

---

## Why AegisVeil? (EN) | Pourquoi AegisVeil ? (FR)

**EN:** Every day, engineers, clinicians, analysts, and recruiters paste `.env` configs, production logs, SEPA wire details, clinical notes, and untrusted resumes into cloud LLMs. Two critical failures happen simultaneously:
1. **Irreversible Data Leakage & Context Loss:** Raw secrets, IBANs, and PII are exposed to third-party servers—while naive `[REDACTED]` masking breaks entity relationships so the AI can no longer reason accurately.
2. **Invisible Adversarial Prompt Injections (`OWASP LLM01`):** Attackers embed zero-width **Plane-14 Unicode Tag payloads (`U+E0000..U+E007F`)** and **Trojan-Source BiDi overrides (`CVE-2021-42574`)** that are **100% invisible to the human eye** yet hijack the LLM's instructions.

**AegisVeil Studio v2.0** is a production-ready, **100% client-side security workstation (Zero Cloud Calls, Zero External APIs)** that intercepts invisible attacks, replaces sensitive entities with **Context-Preserving Semantic Twins**, copies clean prompts straight into **ChatGPT, Claude, or Mistral**, and **re-hydrates** AI answers back to true identities locally behind an **AES-256-GCM Master-Password Vault**.

**FR :** **AegisVeil Studio v2.0** est un poste de sécurité local prêt à l'emploi (**100 % navigateur, zéro serveur**) qui protège vos prompts et fichiers (`.txt`, `.env`, `.log`, `.json`, photos JPEG/PNG) avant tout partage avec une IA. Il intercepte les injections invisibles Unicode `U+E0000`, pseudonymise les données sensibles par *Jumeaux Sémantiques* réversibles chiffrés en `AES-256-GCM`, purge les coordonnées GPS binaires (`0xFFE1`) des images et restaure localement les réponses de ChatGPT, Claude ou Mistral en un clic.

---

## Architectural & Security Engineering Highlights

* **Dual-Path Workstation Auth (Zero Judge Friction + True Local Encryption):**
  * **Master-Password Local Vault:** Derives a 256-bit key via WebCrypto `PBKDF2-HMAC-SHA256` (`100,000` iterations, 128-bit random salt) + `AES-256-GCM` (96-bit IV, 128-bit authentication tag). Locking the session (`Ctrl+L`) encrypts workspace state and clears DOM inputs; wrong passwords fail WebCrypto GCM authentication tag verification.
  * **1-Click Judge Evaluation Session:** Generates an in-memory, non-extractable ephemeral WebCrypto key (`extractable: false`) at eye level on launch so evaluators can test all scenarios in under 2 seconds.
* **Explicit Buffer Zeroization (`Uint8Array.fill(0)`) & Session Purge:**
  * Because JavaScript engines manage immutable `String` primitives via garbage collection, AegisVeil tracks cryptographic `Uint8Array` buffers (salts, IVs, encoded UTF-8 byte buffers, ciphertexts) in an active registry and overwrites them byte-for-byte with `0x00` (`Uint8Array.fill(0)`), drops non-extractable `CryptoKey` handles, and purges `localStorage` / `sessionStorage` upon session wipe.
* **Clipboard-First Direct AI Launchers (ChatGPT, Claude, Mistral):**
  * URL query parameters (`?q=` / `?prompt=`) truncate or fail on multi-kilobyte `.env` and stack-trace logs due to HTTP URI length limits. AegisVeil deterministically writes the sanitized payload to the system clipboard (with toast confirmation) before opening the target AI assistant cleanly.
* **Proportionally Calibrated Risk Index & Second-Pass Output Verification:**
  * Deduplicates repeated entity mentions for realistic exposure scoring (`0/100` idle, moderate for basic contact info, elevated for clinical PII, severe for live secrets/active injections) and **re-runs the full forensic analyzer on the generated output** to prove `0/100` residual leak risk dynamically.
* **Shoulder-Surfing Protection by Default:**
  * Original sensitive values in the Forensic Ledger are masked (`sk_live_••••••E3vR`) by default until explicitly toggled by the authenticated operator.

---

## System Dataflow Architecture

```mermaid
flowchart LR
    subgraph LocalSandbox["Client Browser Workstation (100% Local • 0 Network Leaks)"]
        Auth["WebCrypto Auth Gate\n• PBKDF2-SHA256 (100k) + AES-256-GCM\n• Or Non-Extractable Judge Key"]
        Input["Source Payload\n(.env, .log, Prompt, CV, JPEG)"]
        XRay["UTF-32 Threat X-Ray\n• U+E0000 ASCII Smuggling\n• CVE-2021-42574 BiDi\n• Cyrillic Homographs"]
        MathEngine["Mathematical Verifiers\n• Shannon Entropy H(X)\n• ISO/IEC 7812 Luhn\n• ISO 13616 IBAN MOD-97\n• Base64URL JWT Claims"]
        Cloak["Semantic Twin Engine\n+ 2nd-Pass Zero-Leak Re-Scan"]
        Exif["Binary DataView Parser\n0xFFE1 GPS Stripper & Mosaic"]
        Zeroize["Buffer Zeroizer\nUint8Array.fill(0) & Session Purge"]
    end

    CloudAI["External AI Assistant\n(ChatGPT / Claude / Mistral)"]

    Auth --> Input
    Input --> XRay --> MathEngine --> Cloak
    Input --> Exif
    Cloak -->|"Clipboard-Safe Pseudonyms"| CloudAI
    CloudAI -->|"Pseudonymized Reply"| Cloak
    LocalSandbox --- Zeroize
```

---

## Quick Start (Zero Dependencies, Runs Immediately)

1. **One-Click Local Server (Windows):** Double-click `launch_demo.bat` (starts `http://localhost:8765` for full WebCrypto Secure Context), **or** run:
   ```bash
   python -m http.server 8765
   ```
2. **Run Automated Integrity & Mathematical Vector Tests:**
   ```bash
   python tests/verify_aegisveil.py
   ```
3. **Instant Static Hosting (GitHub Pages / Netlify Drop / Vercel):**
   Upload the repository root directly—zero `npm` build step or backend server required.

---

## Repository Contents

* `index.html` / `styles/main.css` — Custom SVG Cyber-Glass studio UI, optical laser scan animations, print-ready GDPR/OWASP certificate.
* `src/engine-forensics.js` — Shannon entropy, Luhn MOD-10, IBAN MOD-97, JWT live claims decoder, UTF-32 `U+E0000` / BiDi / Homograph scanner, calibrated risk scorer.
* `src/engine-vault.js` — Semantic Twin pseudonymizer, AI response re-hydrator, WebCrypto `AES-256-GCM` workstation lock, and `Uint8Array.fill(0)` buffer zeroizer.
* `src/engine-image.js` — Dual-endian (`II`/`MM`) binary JPEG `0xFFE1` EXIF/GPS parser, synthetic geotagged JPEG generator, and irreversible block-average pixelator.
* `src/engine-graph.js` — Clean 4-column non-overlapping architectural dataflow & risk correlation canvas.
* `src/i18n.js` & `src/app.js` — Complete bilingual (`FR` / `EN`) localization and interactive controller.
* `docs/` — Animated Before/After GIF (`aegisveil-before-after.gif`), verified screenshots, full bilingual hackathon submission dossier (`SUBMISSION_DOSSIER_FR_EN.md`), and 2-minute demo video script (`VIDEO_DEMO_SCRIPT.md`).

---

## Originality, Licensing & Transparency Disclosure

* **Original Engineering:** All forensic parsers, checksum algorithms, binary EXIF/TIFF constructors, canvas dataflow visualizers, and WebCrypto vault controllers were written from scratch for **Dev Winter of Creativity**.
* **Standards & Assets:** Built exclusively on native W3C Web APIs (`crypto.subtle`, `CanvasRenderingContext2D`, `DataView`, `FileReader`) and open-source OFL-1.1 fonts (`Plus Jakarta Sans`, `JetBrains Mono`).
* **AI Tooling Disclosure:** AI coding assistance was utilized for rapid UI iteration, bilingual FR/EN translation polish, and automated QA test scripting; every mathematical validator and cryptographic primitive was deterministically tested.
* **License:** [MIT License](LICENSE).
