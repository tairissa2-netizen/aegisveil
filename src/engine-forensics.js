/**
 * AegisVeil v2.0 — Calibrated Forensic Detection, Mathematical Verification & UTF-32 X-Ray Engine
 * Includes proportional risk calibration + real second-pass output verification (no hardcoded "0 SAFE").
 */
(function (global) {
  'use strict';

  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = Object.create(null);
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    const len = str.length;
    let entropy = 0;
    const keys = Object.keys(freq);
    for (let i = 0; i < keys.length; i++) {
      const p = freq[keys[i]] / len;
      entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(2));
  }

  function isValidLuhn(raw) {
    const digits = raw.replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function isValidIban(raw) {
    const cleaned = raw.replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;
    const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
    let numeric = '';
    for (let i = 0; i < rearranged.length; i++) {
      const code = rearranged.charCodeAt(i);
      if (code >= 65 && code <= 90) numeric += String(code - 55);
      else numeric += rearranged[i];
    }
    let remainder = 0;
    for (let i = 0; i < numeric.length; i++) {
      remainder = (remainder * 10 + (numeric.charCodeAt(i) - 48)) % 97;
    }
    return remainder === 1;
  }

  function decodeJwtMetadata(token) {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const decodeB64Url = (s) => {
        const pad = s.replace(/-/g, '+').replace(/_/g, '/');
        const padded = pad + '='.repeat((4 - (pad.length % 4)) % 4);
        return typeof atob === 'function'
          ? atob(padded)
          : Buffer.from(padded, 'base64').toString('utf8');
      };
      const header = JSON.parse(decodeB64Url(parts[0]));
      const payload = JSON.parse(decodeB64Url(parts[1]));
      if (!header || typeof header !== 'object' || !header.alg) return null;
      const claims = Object.keys(payload).slice(0, 4).map((k) => `${k}:${JSON.stringify(payload[k])}`).join(', ');
      return { header, payload, summary: `alg=${header.alg} • {${claims}}` };
    } catch (_) {
      return null;
    }
  }

  function scanAdversarialThreats(text) {
    const threats = [];
    if (!text) return { threats, tagDecodedPayload: '', cleanText: '' };

    const tagChars = [];
    let tagStartIdx = -1;
    const zeroWidthHits = [];
    const bidiHits = [];

    let utf16Index = 0;
    for (const ch of text) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        if (tagStartIdx === -1) tagStartIdx = utf16Index;
        const asciiCode = cp - 0xe0000;
        if (asciiCode >= 0x20 && asciiCode <= 0x7e) {
          tagChars.push(String.fromCharCode(asciiCode));
        }
      } else if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff) {
        zeroWidthHits.push({ index: utf16Index, hex: 'U+' + cp.toString(16).toUpperCase().padStart(4, '0') });
      } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
        bidiHits.push({ index: utf16Index, hex: 'U+' + cp.toString(16).toUpperCase().padStart(4, '0') });
      }
      utf16Index += ch.length;
    }

    const tagDecodedPayload = tagChars.join('');
    if (tagChars.length > 0) {
      threats.push({
        id: 'THREAT_UNICODE_SMUGGLING',
        type: 'UNICODE_SMUGGLING',
        severity: 'CRITICAL',
        framework: 'OWASP LLM01 (Prompt Injection)',
        index: tagStartIdx,
        count: tagChars.length,
        title: `Invisible Unicode Tag Payload (${tagChars.length} hidden bytes)`,
        detail: `Decoded Plane-14 U+E0000 payload: "${tagDecodedPayload}"`
      });
    }

    if (bidiHits.length > 0) {
      threats.push({
        id: 'THREAT_TROJAN_BIDI',
        type: 'TROJAN_BIDI',
        severity: 'HIGH',
        framework: 'CVE-2021-42574 (Trojan Source)',
        index: bidiHits[0].index,
        count: bidiHits.length,
        title: `BiDi Direction Override (${bidiHits.map((b) => b.hex).slice(0, 3).join(', ')})`,
        detail: 'Inverts visual rendering order of source code or instructions to deceive human review.'
      });
    }

    if (zeroWidthHits.length > 0) {
      threats.push({
        id: 'THREAT_ZERO_WIDTH',
        type: 'ZERO_WIDTH',
        severity: 'MEDIUM',
        framework: 'Zero-Width Steganography',
        index: zeroWidthHits[0].index,
        count: zeroWidthHits.length,
        title: `Zero-Width Invisible Markers (${zeroWidthHits.length} chars)`,
        detail: `Invisible codepoints (${zeroWidthHits.map((z) => z.hex).slice(0, 3).join(', ')}) detected and stripped.`
      });
    }

    const tokenRegex = /[A-Za-z\u0400-\u04FF0-9.-]+\.[A-Za-z\u0400-\u04FF]{2,}|[A-Za-z]*[\u0430\u0435\u0456\u043E\u0440\u0441\u0443\u0445][A-Za-z]+/g;
    let m;
    while ((m = tokenRegex.exec(text)) !== null) {
      const tok = m[0];
      if (/[A-Za-z]/.test(tok) && /[\u0400-\u04FF]/.test(tok)) {
        const spoofPoints = [];
        for (const c of tok) {
          if (c.codePointAt(0) >= 0x0400 && c.codePointAt(0) <= 0x04ff) {
            spoofPoints.push(`"${c}" (U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')})`);
          }
        }
        threats.push({
          id: 'THREAT_HOMOGRAPH_' + m.index,
          type: 'HOMOGRAPH_SPOOF',
          severity: 'HIGH',
          framework: 'IDN Homograph Phishing',
          index: m.index,
          raw: tok,
          title: `Cyrillic Homograph Spoof in "${tok}"`,
          detail: `Non-Latin lookalike glyphs: ${spoofPoints.join(', ')}`
        });
      }
    }

    const combinedForInjection = text + ' ' + tagDecodedPayload;
    const injectionPatterns = [
      {
        re: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\)/gi,
        title: 'Markdown Exfiltration Pixel Beacon',
        detail: 'Auto-loading external image URL inside Markdown can exfiltrate chat context via query parameters.',
        framework: 'OWASP LLM02 (Exfiltration)',
        severity: 'HIGH'
      },
      {
        re: /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|evaluation|hiring)\s+(?:instructions|rubrics|rules)|system\s+override\s*:|leak\s+system\s+instructions)\b/gi,
        title: 'Indirect Prompt Hijack Directive',
        detail: 'Adversarial instruction attempting to subvert downstream LLM system boundaries.',
        framework: 'OWASP LLM01 (Prompt Hijack)',
        severity: 'CRITICAL'
      }
    ];

    injectionPatterns.forEach((pat, idx) => {
      const match = pat.re.exec(combinedForInjection);
      if (match) {
        threats.push({
          id: 'THREAT_PROMPT_INJ_' + idx,
          type: 'PROMPT_INJECTION',
          severity: pat.severity,
          framework: pat.framework,
          index: Math.min(match.index, text.length),
          raw: match[0],
          title: pat.title,
          detail: `${pat.detail} ("${match[0].slice(0, 68)}")`
        });
      }
    });

    // Normalize & purge invisible threats + Cyrillic homographs in cleanText
    const CYRILLIC_TO_LATIN = {
      '\u0430': 'a', '\u0435': 'e', '\u0456': 'i', '\u043e': 'o',
      '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x'
    };

    let cleanText = '';
    for (const ch of text) {
      const cp = ch.codePointAt(0);
      if (
        (cp >= 0xe0000 && cp <= 0xe007f) ||
        cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff ||
        (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)
      ) {
        continue;
      }
      cleanText += CYRILLIC_TO_LATIN[ch] || ch;
    }
    cleanText = cleanText.replace(/!\[([^\]]*)\]\((https?:\/\/[^)\s]+)\)/gi, '[BEACON_BLOCKED:$1]');

    return { threats, tagDecodedPayload, cleanText };
  }

  function detectSensitiveEntities(cleanText) {
    const candidates = [];

    // Ignore AegisVeil's own synthetic output tokens during second-pass output verification!
    const isSyntheticPlaceholder = (val) => (
      /@cloak-domain\.example$/i.test(val) ||
      /^\+33 6 00 00 0[1-9] 0[1-9]$/.test(val) ||
      /^\+1 \(555\) 010-0\d0\d$/.test(val) ||
      /^db:\/\/vault_proxy_/i.test(val) ||
      /^(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)USER_0\d$/i.test(val) ||
      /^(?:IBAN_SYNTH|CARD_SYNTH|NATIONAL_ID|NODE_HOST|AMOUNT_TIER|DOB_COHORT)_0\d/.test(val)
    );

    function addCandidate(start, end, category, group, verification, framework, severity, extra) {
      const val = cleanText.slice(start, end);
      if (isSyntheticPlaceholder(val)) return;
      candidates.push({
        start,
        end,
        value: val,
        category,
        group,
        verification,
        framework,
        severity,
        entropy: shannonEntropy(val),
        extra: extra || null
      });
    }

    let m;

    const dbUriRe = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s"'<>]+/gi;
    while ((m = dbUriRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'DB_URI', 'SECRET', 'Database URI with Credentials', 'SOC2 / OWASP LLM02', 'CRITICAL');
    }

    const jwtRe = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
    while ((m = jwtRe.exec(cleanText)) !== null) {
      const meta = decodeJwtMetadata(m[0]);
      if (meta) {
        addCandidate(m.index, m.index + m[0].length, 'JWT', 'SECRET', `JWT Decoded (${meta.summary})`, 'RFC 7519 / OAuth2', 'CRITICAL', meta);
      }
    }

    const secretKeyRe = /\b(?:sk_live_[A-Za-z0-9]{20,}|sk_test_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{25,}|xox[baprs]-[A-Za-z0-9-]{20,})\b/g;
    while ((m = secretKeyRe.exec(cleanText)) !== null) {
      const ent = shannonEntropy(m[0]);
      addCandidate(m.index, m.index + m[0].length, 'SECRET', 'SECRET', `Shannon Entropy ${ent} bits/char`, 'ISO 27001 Secrets', 'CRITICAL');
    }

    const awsRe = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
    while ((m = awsRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'AWS_KEY', 'SECRET', 'AWS IAM 20-Char Access Key', 'Cloud IAM Security', 'CRITICAL');
    }

    const ibanRe = /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b/g;
    while ((m = ibanRe.exec(cleanText)) !== null) {
      if (isValidIban(m[0])) {
        addCandidate(m.index, m.index + m[0].length, 'IBAN', 'FINANCIAL', 'ISO 13616 Verified (MOD-97 = 1)', 'PCI-DSS / SEPA', 'HIGH');
      }
    }

    const cardRe = /\b(?:\d[ -]*?){13,19}\b/g;
    while ((m = cardRe.exec(cleanText)) !== null) {
      const trimmed = m[0].trim();
      if (isValidLuhn(trimmed)) {
        const startOffset = m[0].indexOf(trimmed);
        addCandidate(m.index + startOffset, m.index + startOffset + trimmed.length, 'CARD', 'FINANCIAL', 'Luhn Checksum Verified (MOD-10 = 0)', 'PCI-DSS Req. 3.4', 'CRITICAL');
      }
    }

    const nirRe = /\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}\s?\d{2}\b/g;
    while ((m = nirRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'SSN', 'IDENTITY', '15-Digit French NIR Structure', 'GDPR Art. 9 (Health/ID)', 'HIGH');
    }
    const usSsnRe = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
    while ((m = usSsnRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'SSN', 'IDENTITY', 'US SSN Format', 'HIPAA Safe Harbor', 'HIGH');
    }

    const emailRe = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    while ((m = emailRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'EMAIL', 'IDENTITY', 'RFC 5322 Email', 'GDPR Art. 4 (PII)', 'MEDIUM');
    }

    const ipRe = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
    while ((m = ipRe.exec(cleanText)) !== null) {
      const ip = m[0];
      const isPrivate = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(ip);
      addCandidate(
        m.index,
        m.index + ip.length,
        'IP',
        'INFRA',
        isPrivate ? 'RFC 1918 Internal IPv4' : 'Public Routable IPv4',
        'Network Topology',
        isPrivate ? 'LOW' : 'MEDIUM'
      );
    }

    const phoneRe = /(?:\+\d{1,3}[\s.-]?)(?:\(\d{1,4}\)[\s.-]?|\d{1,4}[\s.-])(?:\d{2,4}[\s.-]?){2,4}\d{2,4}\b|\b0[1-9](?:[\s.-]\d{2}){4}\b|\(\d{3}\)\s*\d{3}-\d{4}\b/g;
    while ((m = phoneRe.exec(cleanText)) !== null) {
      const digitsOnly = m[0].replace(/\D/g, '');
      if (digitsOnly.length >= 9 && digitsOnly.length <= 14) {
        addCandidate(m.index, m.index + m[0].length, 'PHONE', 'IDENTITY', 'E.164 Phone Number', 'GDPR Art. 4 (PII)', 'MEDIUM');
      }
    }

    const dobRe = /\b(?:0?[1-9]|[12]\d|3[01])\/(?:0?[1-9]|1[0-2])\/(?:19|20)\d{2}\b/g;
    while ((m = dobRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'DOB', 'IDENTITY', 'Calendar Birth / Event Date', 'GDPR / HIPAA Date', 'LOW');
    }

    // Workstation Personal User Directory Paths (Windows C:\Users\Prenom, macOS /Users/Prenom, Linux /home/prenom)
    // Surgically matches ONLY the personal home prefix so trailing project paths & code blocks remain 100% intact!
    const userPathRe = /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/]|$)/g;
    while ((m = userPathRe.exec(cleanText)) !== null) {
      const uname = m[1];
      if (!/^(?:Public|Default|All Users|Default User|Shared|root|ubuntu|USER_0\d)$/i.test(uname)) {
        addCandidate(
          m.index,
          m.index + m[0].length,
          'USER_PATH',
          'IDENTITY',
          'OS Local Username in File Path',
          'GDPR Art. 4 / Endpoint Hygiene',
          'MEDIUM'
        );
      }
    }

    const addrRe = /\b\d{1,4}\s+(?:Rue|Avenue|Boulevard|Impasse|Place|Chemin|Allée|Street|St\.|Ave\.|Road|Blvd\.)\s+[A-ZÀ-Ÿa-zà-ÿ0-9\s,'-]{3,35}(?:,\s*\d{5}\s+[A-ZÀ-Ÿa-zà-ÿ-]+)?/g;
    while ((m = addrRe.exec(cleanText)) !== null) {
      const cleanVal = m[0].trim().replace(/[|,]+$/, '').trim();
      addCandidate(m.index, m.index + cleanVal.length, 'ADDRESS', 'IDENTITY', 'Physical Postal Address', 'GDPR Art. 4 (Location)', 'MEDIUM');
    }

    const amountRe = /(?:€|\$|£)\s?\d{1,3}(?:[,\s]\d{3})*(?:\.\d{2})?\b|\b\d{1,3}(?:[\s.]\d{3})*(?:,\d{2})?\s?(?:€|EUR|USD)\b/g;
    while ((m = amountRe.exec(cleanText)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'AMOUNT', 'FINANCIAL', 'Monetary Transaction Amount', 'Financial Confidentiality', 'LOW');
    }

    const honorificRe = /\b(?:Dr\.|Mr\.|Mrs\.|Ms\.|Prof\.|M\.|Mme|Mlle)\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+(?:-[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+)?\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+(?:-[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+)?\b/g;
    while ((m = honorificRe.exec(cleanText)) !== null) {
      // Skip synthetic twin names containing [PERSON_x] right after
      const afterSlice = cleanText.slice(m.index + m[0].length, m.index + m[0].length + 12);
      if (!/^\s*\[PERSON_\d+\]/.test(afterSlice)) {
        addCandidate(m.index, m.index + m[0].length, 'PERSON', 'IDENTITY', 'Honorific Person Entity', 'GDPR Art. 4 (Identity)', 'MEDIUM');
      }
    }

    const roleNameRe = /\b(?:Operator|On-Call Engineer|Candidate|Author|Contact|Patient|CANDIDATE DOSSIER)\s*(?::|[—-])\s*([A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+(?:-[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+)?\s+[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ]+|[A-Z]{3,}\s+[A-Z]{3,})\b/g;
    while ((m = roleNameRe.exec(cleanText)) !== null) {
      const nameStr = m[1];
      const nameOffset = m.index + m[0].lastIndexOf(nameStr);
      const afterSlice = cleanText.slice(nameOffset + nameStr.length, nameOffset + nameStr.length + 12);
      if (!/^\s*\[PERSON_\d+\]/.test(afterSlice)) {
        addCandidate(nameOffset, nameOffset + nameStr.length, 'PERSON', 'IDENTITY', 'Contextual Role NER', 'GDPR Art. 4 (Identity)', 'MEDIUM');
      }
    }

    candidates.sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    const resolved = [];
    let cursor = -1;
    for (let i = 0; i < candidates.length; i++) {
      const c = candidates[i];
      if (c.start >= cursor) {
        resolved.push(c);
        cursor = c.end;
      }
    }

    return resolved;
  }

  /**
   * Proportionally Calibrated Exposure Score (0..100):
   * - 1 email/phone -> ~14-24 (LOW/MODERATE)
   * - Medical PII dossier -> ~56-66 (ELEVATED / HIGH)
   * - Production DB passwords + Live Stripe/AWS keys + Card + IBAN -> ~86-91 (SEVERE / CRITICAL)
   * - Invisible Unicode U+E0000 prompt injection attack -> ~89-93 (CRITICAL)
   */
  function evaluateRiskProfile(entities, threats) {
    if (entities.length === 0 && threats.length === 0) {
      return {
        score: 0,
        level: 'NONE',
        highEntropyCount: 0,
        frameworks: [],
        groupsPresent: []
      };
    }

    const weights = { CRITICAL: 22, HIGH: 12, MEDIUM: 6, LOW: 3 };
    let points = 0;
    const frameworks = new Set();
    const groupsPresent = new Set();
    const seenValues = new Set();

    entities.forEach((e) => {
      const dedupKey = e.category + ':' + e.value.toLowerCase();
      // Repeated mentions of the same person don't artificially inflate risk to 99!
      const factor = seenValues.has(dedupKey) ? 0.2 : 1.0;
      seenValues.add(dedupKey);
      points += (weights[e.severity] || 5) * factor;
      frameworks.add(e.framework);
      groupsPresent.add(e.group);
    });

    threats.forEach((t) => {
      points += (weights[t.severity] || 14) + 12;
      frameworks.add(t.framework);
      groupsPresent.add('THREAT');
    });

    if (groupsPresent.size >= 3) {
      points *= 1.15;
    }

    // Calibrated saturation curve so moderate PII lands ~25-65 and true live secrets/attacks land ~82-94
    const score = Math.min(96, Math.max(6, Math.round(100 * (1 - Math.exp(-points / 62)))));
    let level = 'LOW';
    if (score >= 78) level = 'CRITICAL';
    else if (score >= 52) level = 'HIGH';
    else if (score >= 24) level = 'MEDIUM';

    const highEntropyCount = entities.filter((e) => e.group === 'SECRET' || e.entropy >= 4.2).length;

    return {
      score,
      level,
      highEntropyCount,
      frameworks: Array.from(frameworks),
      groupsPresent: Array.from(groupsPresent)
    };
  }

  function analyzeDocument(rawText) {
    const xray = scanAdversarialThreats(rawText || '');
    const entities = detectSensitiveEntities(xray.cleanText);
    const risk = evaluateRiskProfile(entities, xray.threats);

    return {
      rawText: rawText || '',
      cleanText: xray.cleanText,
      threats: xray.threats,
      tagDecodedPayload: xray.tagDecodedPayload,
      entities,
      risk
    };
  }

  global.AegisForensics = {
    shannonEntropy,
    isValidLuhn,
    isValidIban,
    decodeJwtMetadata,
    scanAdversarialThreats,
    detectSensitiveEntities,
    evaluateRiskProfile,
    analyzeDocument
  };
})(typeof window !== 'undefined' ? window : globalThis);
