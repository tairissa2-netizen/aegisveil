# Dossier Officiel de Soumission — Dev Winter of Creativity (EN & FR)

> **Conseil stratégique :** Comme *Dev Winter of Creativity* est un hackathon mondial évalué principalement en anglais, copiez-collez la **Version Anglaise (Section A)** sur le formulaire officiel (Devpost / plateforme), et uploadez `docs/aegisveil-before-after.gif` en **première image / aperçu média** ! La **Version Française complète (Section B)** est juste en dessous.

---

# SECTION A — READY-TO-PASTE ENGLISH SUBMISSION (ALL 10 REQUIRED POINTS)

## 1. Project Title & Selected Domains
* **Project Title:** **AegisVeil — Zero-Knowledge AI Privacy Firewall, Reversible AES-256 Vault & Invisible Threat X-Ray**
* **Primary Category (for Top 10 Thematic Excellence Award):** Cybersecurity and Digital Privacy
* **Multidisciplinary Domains Combined:**
  1. Cybersecurity & Digital Privacy *(WebCrypto AES-256-GCM Vault, Binary EXIF/GPS Stripping, Buffer Zeroization)*
  2. Artificial Intelligence & Machine Learning *(Responsible AI, Reversible Context-Preserving LLM Pseudonymization, OWASP LLM01 Prompt-Injection Defense)*
  3. Creative Design, Data Visualization & Digital Media *(Kinetic Optical Scan UI, 4-Column Interactive Dataflow Architecture, Forensic Image Studio)*

## 2. The Problem or Opportunity Addressed
Generative AI assistants (ChatGPT, Claude, Mistral, Gemini) have become indispensable across software engineering, healthcare, finance, and human resources. Yet pasting real-world work into cloud AI creates **two severe, unsolved risks**:
1. **Sensitive Data & Secret Exposure vs. Broken AI Reasoning:** Professionals routinely leak live API keys, database connection URIs, SEPA IBANs, payment cards, and regulated patient PII (GDPR Art. 9 / HIPAA) into external prompts. Conventional `[REDACTED]` masking destroys relational logic—if two doctors, two microservices, or two bank accounts both become `[REDACTED]`, the AI can no longer reason accurately.
2. **Invisible Adversarial Prompt Injections (`OWASP LLM01`):** Attackers increasingly weaponize **Unicode Plane-14 Tag characters (`U+E0000..U+E007F`)**, **Trojan-Source BiDi overrides (`CVE-2021-42574`)**, and **mixed-script Cyrillic homographs** inside resumes, documents, and code snippets. These payloads are **100% invisible to human reviewers** on screen, yet LLMs read them as plain-text system override instructions.
3. **Visual & Geolocation Metadata Leaks:** Sharing screenshots or workplace photos leaks exact binary `0xFFE1` GPS coordinates, device serial numbers, and visible sticky-note credentials.

## 3. Motivation Behind Developing AegisVeil
We noticed a paradox in modern privacy tools: many "AI privacy" solutions require uploading your confidential documents to yet another third-party cloud API or browser proxy—defeating the very principle of zero-knowledge privacy! Our motivation was to engineer a **100% local-first, zero-server browser workstation** that anyone can use today in 1 click—combining genuine cryptographic workstation security with visual clarity so users actually *see* and *understand* invisible threats before sharing data with AI.

## 4. Intended Users & Target Audience
* **Software Engineers & DevSecOps Teams:** Debugging `.env` configs, crash logs, JWTs, and SQL/Postgres URIs with AI coding assistants without leaking production credentials.
* **Healthcare, Legal & Financial Analysts:** Summarizing clinical cases, contracts, and SEPA wire audits under GDPR, HIPAA, and PCI-DSS constraints while preserving multi-entity AI logic.
* **HR Teams & AI Agent Builders:** Screening external resumes and RAG documents safely against invisible Unicode prompt-injection attacks.
* **Journalists, Researchers & Everyday AI Users:** Stripping hidden GPS EXIF bytes and irreversibly pixelating sensitive visual regions before publishing photos.

## 5. Proposed Solution & Core Objectives
**AegisVeil Studio v2.0** acts as an instant local airlock between the user's workstation and any cloud AI:
* **Intercept & Disarm Invisible Attacks:** Scans every UTF-32 codepoint to reveal, decode, and purge hidden `U+E0000` ASCII-smuggled instructions, BiDi overrides, zero-width markers, Markdown tracking beacons, and Cyrillic homographs.
* **Pseudonymize Without Losing Intelligence:** Replaces verified PII, secrets, and infrastructure identifiers with deterministic **Semantic Twins** (`Dr. Sophie Mercier` → `Dr. Claire Renaud [PERSON_1]`, `185.220.101.44` → `NODE_HOST_02`) so external LLMs deliver 100% accurate answers.
* **Re-Hydrate Locally Behind AES-256-GCM:** Encrypts the reversible translation table locally using a Master Password (`PBKDF2-HMAC-SHA256`, 100,000 iterations + `AES-256-GCM`) and restores real identities inside the AI's reply in 1 click.

## 6. Key Features & Functionalities
1. **Master-Password Workstation Lock & 1-Click Ephemeral Judge Key:** Real `AES-256-GCM` local vault locking (`Ctrl+L`) with cryptographic authentication tag verification, paired with an eye-level **1-Click Judge Demo Access** generating a non-extractable ephemeral WebCrypto `CryptoKey` (`extractable: false`).
2. **Threat Interception Theatre & UTF-32 X-Ray Simulator:** Dramatically exposes invisible `U+E0000` payloads and includes an interactive **Steganography Lab** where users can encode their own invisible test string and watch AegisVeil intercept it live.
3. **Mathematical Verification & Second-Pass Output Re-Scan:** Eliminates false positives using **Shannon Entropy $H(X)$**, **ISO/IEC 7812 Luhn** card checksums, **ISO 13616 IBAN MOD-97** arithmetic, and live **Base64URL JWT claim decoding**—then re-scans the sanitized output to prove `0/100` residual leak risk.
4. **Clipboard-First Direct AI Launchers (ChatGPT, Claude, Mistral) & File Import:** Supports real `.txt`, `.env`, `.log`, `.json`, `.csv`, and `.md` files and copies safe prompts reliably without fragile URL query-length limits.
5. **Binary EXIF/GPS Stripper & Irreversible Pixel Redactor:** Dual-endian (`II`/`MM`) `DataView` binary parser for JPEG `0xFFE1` TIFF/GPS and PNG chunks, paired with block-average Canvas mosaic redaction and byte-level zero-metadata export verification.
6. **4-Column Structured Dataflow Architecture & Buffer Zeroization:** Clean non-overlapping visual risk correlation diagram, shoulder-surfing `••••` default secret masking, printable GDPR/OWASP Audit Certificate, and explicit `Uint8Array.fill(0)` buffer zeroization.

## 7. Technologies, Tools, Frameworks & Methodologies Used
* **Core Runtime:** Pure Vanilla ES6+ JavaScript, HTML5, CSS3 Custom Design System (*zero external npm runtime dependencies, zero backend servers, 100% offline capable*).
* **Cryptography:** Native W3C **Web Crypto API** (`crypto.subtle`: `PBKDF2-HMAC-SHA256` 100k iterations, `AES-256-GCM` 96-bit IV & 128-bit auth tag, non-extractable `CryptoKey` handles, `Uint8Array.fill(0)` memory zeroization).
* **Binary & Visual Forensics:** `ArrayBuffer` / `DataView` binary EXIF/TIFF/PNG parser, HTML5 `Canvas 2D` pixel manipulation & cubic-Bezier dataflow rendering, full bilingual (`FR`/`EN`) localization architecture.
* **Verification & Media Pipeline:** Python 3.12 automated DOM/i18n/mathematical vector test suite (`verify_aegisveil.py`) and Pillow animated Before/After GIF compiler.

## 8. How AegisVeil Differs from Existing Approaches
| Existing Tools | AegisVeil Studio v2.0 |
| :--- | :--- |
| Cloud DLP APIs require sending raw secrets to an external server first | **100% Client-Side Browser Execution** — zero bytes ever leave the device |
| Destructive `[REDACTED]` tags break multi-entity AI reasoning | **Reversible Semantic Twins** preserve 100% of relational logic + 1-click local re-hydration |
| Blind to invisible `U+E0000` Unicode prompt injections & BiDi attacks | **Built-in UTF-32 Steganography & Prompt-Injection X-Ray** |
| Text-only or image-only single-purpose utilities | **Unified Text, Code, `.env`/`.log` & Binary EXIF Photo Workstation** with real AES-256-GCM lock |

## 9. Real-World Applications & Practical Relevance
AegisVeil is immediately usable today—requiring zero installation, zero API keys, and zero subscription—by hospital teams preparing AI clinical syntheses, fintech engineers debugging payment incidents, startups auditing smart contracts or `.env` configurations, and security educators teaching OWASP LLM Top 10 defenses interactively.

## 10. Current Development Status, Transparency Disclosure & Future Roadmap
* **Current Status:** Fully functional v2.0 web application passing 86/86 automated DOM bindings, 58/58 bilingual EN/FR localization keys, mathematical checksum vectors, and live Chromium verification with 0 console errors.
* **Transparency & External Resources Disclosure:** All algorithms, binary parsers, cryptographic controllers, and UI components were originally authored under the MIT License using standard W3C browser APIs and OFL-1.1 open fonts (`Plus Jakarta Sans`, `JetBrains Mono`). AI development assistants were transparently used to accelerate UI refinement, bilingual translation checks, and QA automation; all cryptographic and mathematical logic was deterministically verified.
* **Future Roadmap:** Browser WebExtension (`Manifest V3`) injecting AegisVeil directly into ChatGPT/Claude input boxes, local WebAssembly OCR for automatic text detection inside screenshots, and enterprise policy pack exports.

---

# SECTION B — VERSION FRANÇAISE COMPLÈTE (10 POINTS OFFICIELS)

1. **Titre & Domaines :** **AegisVeil — Pare-feu Local de Confidentialité IA, Coffre Réversible AES-256 & Rayons X Anti-Menaces Invisibles** | Catégorie principale : *Cybersécurité et confidentialité numérique* (croisée avec *IA Responsable* et *Design & Visualisation interactive*).
2. **Problème abordé :** Fuite quotidienne de secrets API, IBAN, codes `.env` et données patients (RGPD Art. 9) dans les prompts envoyés aux IA cloud ; perte de logique causée par les `[REDACTED]` classiques ; et attaques invisibles par **stéganographie Unicode `U+E0000` (OWASP LLM01)** capables de détourner un LLM à l'insu d'un relecteur humain.
3. **Motivation :** Créer un sas de sécurité **100 % local dans le navigateur (zéro serveur tiers)**, utilisable immédiatement sans clé API, alliant rigueur cryptographique réelle et pédagogie visuelle.
4. **Public cible :** Développeurs/DevSecOps, médecins et analystes financiers soumis au RGPD/PCI-DSS, recruteurs utilisant l'IA sur des CV externes, chercheurs et citoyens.
5. **Solution proposée :** Poste local interceptant les injections invisibles UTF-32, remplaçant les données sensibles par des **Jumeaux Sémantiques cohérents** pour préserver 100 % du raisonnement de ChatGPT/Claude/Mistral, puis restaurant les vraies valeurs localement derrière un coffre chiffré **WebCrypto AES-256-GCM**.
6. **Fonctionnalités clés :** Verrouillage du poste par Mot de Passe Maître (`PBKDF2-SHA256` 100k itérations + `AES-256-GCM`) + **Accès Démo Jury en 1 clic** (`CryptoKey` éphémère `extractable: false`) ; Théâtre d'interception Unicode `U+E0000` ; validateurs mathématiques (Entropie de Shannon, Luhn, IBAN MOD-97, JWT) ; re-scan réel de la sortie ; purge binaire EXIF/GPS (`0xFFE1`) & pixelisation Canvas ; graphe structuré en 4 colonnes ; zéroïsation explicite des buffers (`Uint8Array.fill(0)`).
7. **Technologies :** HTML5, CSS3, JavaScript ES6+ sans dépendance externe, API natives W3C (`Web Crypto API`, `DataView`, `Canvas 2D`), suite de tests Python 3.12.
8. **Différenciation :** Zéro appel réseau (contrairement aux API DLP cloud), réversibilité logique complète (contrairement au masquage destructif), et protection simultanée contre les fuites sortantes *et* les injections entrantes invisibles.
9. **Pertinence concrète :** Prêt à l'emploi dès aujourd'hui avec import de vrais fichiers (`.txt`, `.env`, `.log`, `.json`, photos) et lanceurs directs presse-papiers vers ChatGPT, Claude et Mistral.
10. **État actuel, transparence & suite :** Prototype v2.0 complet et vérifié (licence MIT). Divulgation transparente : utilisation d'API Web standards, polices libres OFL-1.1 et assistance IA pour l'accélération des tests et de la documentation bilingue. Prochaines étapes : extension navigateur Chrome/Firefox directe et OCR local WebAssembly.
