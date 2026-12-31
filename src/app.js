/**
 * AegisVeil Studio v2.0 — Main Controller
 * Features:
 *  - True WebCrypto AES-256-GCM Master-Password Workstation Lock & Account Auth (+ 1-Click Ephemeral Judge Session)
 *  - Zero unsolicited pre-filled fake text: starts clean & ready for real prompts/files, with 1-click sandbox demos
 *  - Honest second-pass output verification (re-runs analyzeDocument on cloakedText!)
 *  - Kinetic optical laser scan sweep, Threat Interception Theatre & emerald decryption wave
 *  - Default masking (••••) of sensitive originals on screen to prevent shoulder-surfing
 */
(function () {
  'use strict';

  const { SCENARIOS, UI_STRINGS, encodeUnicodeTagSmuggling } = window.AegisI18n;
  const { analyzeDocument } = window.AegisForensics;
  const {
    cloakDocument,
    populateSimulatedAiReply,
    rehydrateAiResponse,
    encryptVaultSnapshot,
    getStoredAccountMeta,
    createLocalAccount,
    unlockLocalAccount,
    lockWorkspaceWithPassword,
    initEphemeralSessionKey,
    zeroizeBuffersAndPurgeSession,
    wipeAllLocalData
  } = window.AegisVault;
  const { parseImageMetadata, generateSyntheticGeotaggedPhoto, renderRedactedCanvas } = window.AegisImage;
  const { BlastRadiusGraph } = window.AegisGraph;

  const state = {
    lang: 'en',
    unlocked: true,
    username: 'Ephemeral Session',
    masterPass: '', // Held strictly in JS closure while unlocked; wiped on lock!
    activeScenario: null,
    activeTab: 'firewall',
    cloakMode: 'semantic',
    revealRawSecrets: false,
    analysis: null,
    cloaked: null,
    outputVerification: null,
    graphCloakedView: true,
    graphInstance: null,
    lastVaultCipher: null,
    // Image redactor state
    imgSource: null,
    imgBoxes: [],
    imgTool: 'pixelate',
    imgFileName: '',
    imgBeforeMetaCount: 0,
    isDrawingBox: false,
    drawStart: null
  };

  const els = {};

  function cacheElements() {
    [
      'authGateModal', 'authForm', 'authModeHeading', 'authUserRow', 'authUsernameInput',
      'authPasswordInput', 'authErrorBox', 'btnAuthSubmit', 'btnJudgeQuickStart',
      'btnAuthExit', 'btnResetVaultProfile',
      'sessionStatusBadge', 'sessionUserLabel', 'btnLockWorkspace', 'btnAuditCert',
      'langFr', 'langEn', 'textFileInput', 'btnTriggerScan',
      'kpiInputScore', 'kpiInputBadge', 'kpiInputBar',
      'kpiOutputScore', 'kpiOutputBadge', 'kpiOutputSub',
      'kpiEntityCount', 'kpiVaultCount', 'kpiThreatCount', 'kpiThreatCaption', 'threatMetricCard',
      'emptyHeroShowcase', 'threatTheatreBanner', 'theatreHeadline', 'btnToggleXrayDrawer',
      'smuggledDecodeBox', 'smuggledDecodedText', 'theatreCardsRow',
      'xrayDrawer', 'btnCloseXrayDrawer', 'xrayStreamView', 'stegoPayloadInput', 'btnInjectStego',
      'laserScanOverlay', 'btnOpenXrayQuick', 'btnClearInput', 'rawInput',
      'activeScenarioDomain', 'charStats', 'cloakModeSelect', 'btnCopySafe', 'cloakedPreview',
      'btnSimulateAi', 'btnRehydrateNow', 'aiReplyInput', 'rehydratedOutputWrap',
      'rehydratedOutput', 'rehydrateCountBadge',
      'btnToggleRevealSecrets', 'revealSecretsText', 'detectionsTableBody',
      'btnLoadSamplePhoto', 'imageFileInput', 'btnUndoBox', 'btnDownloadCleanImg',
      'imageDropZone', 'redactionCanvas', 'cleanExportProof',
      'exifBytesBadge', 'exifFileName', 'gpsAlertCard', 'exifTagsList',
      'btnGraphSafe', 'btnGraphRaw', 'blastGraphCanvas', 'graphSelectionDetail',
      'btnExportVault', 'btnPanicWipe', 'vaultPassInput', 'btnSealVault',
      'vaultCipherName', 'vaultSaltIv', 'vaultAuthTag', 'vaultCipherHex',
      'appToast', 'auditModal', 'auditModalBody', 'btnPrintCert', 'btnCloseModal'
    ].forEach((id) => {
      els[id] = document.getElementById(id);
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg) {
    els.appToast.textContent = msg;
    els.appToast.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => els.appToast.classList.add('hidden'), 1700);
  }

  /* ==================== KINETIC LASER SCAN ANIMATION ==================== */
  function triggerLaserScan() {
    if (!els.laserScanOverlay) return;
    els.laserScanOverlay.classList.remove('scanning');
    void els.laserScanOverlay.offsetWidth; // Force reflow
    els.laserScanOverlay.classList.add('scanning');
  }

  /* ==================== WORKSTATION AUTH & LOCK SCREEN ==================== */
  function refreshAuthGateUI() {
    const existing = getStoredAccountMeta();
    els.authErrorBox.classList.add('hidden');
    els.authPasswordInput.value = '';
    if (existing && existing.username) {
      els.authModeHeading.textContent = state.lang === 'fr'
        ? `Coffre Verrouillé — ${existing.username}`
        : `Locked Vault — ${existing.username}`;
      els.authUsernameInput.value = existing.username;
      els.authUserRow.classList.add('hidden');
      els.btnResetVaultProfile.classList.remove('hidden');
      els.btnAuthSubmit.textContent = UI_STRINGS[state.lang].unlockBtn;
    } else {
      els.authModeHeading.textContent = state.lang === 'fr'
        ? 'Créer un Coffre Local Protégé par Mot de Passe'
        : 'Create Password-Protected Local Vault';
      els.authUserRow.classList.remove('hidden');
      els.btnResetVaultProfile.classList.add('hidden');
      els.btnAuthSubmit.textContent = UI_STRINGS[state.lang].createVaultBtn;
    }
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    els.authErrorBox.classList.add('hidden');
    const pass = els.authPasswordInput.value;
    if (!pass || pass.length < 4) {
      els.authErrorBox.textContent = state.lang === 'fr'
        ? 'Veuillez choisir un mot de passe maître d\'au moins 4 caractères.'
        : 'Please enter a master password (min 4 characters).';
      els.authErrorBox.classList.remove('hidden');
      return;
    }

    const existing = getStoredAccountMeta();
    try {
      if (existing) {
        const unlockedData = await unlockLocalAccount(pass);
        state.unlocked = true;
        state.username = unlockedData.username || existing.username;
        state.masterPass = pass;
        if (unlockedData.savedWorkspace && unlockedData.savedWorkspace.rawText) {
          els.rawInput.value = unlockedData.savedWorkspace.rawText;
        }
      } else {
        const user = els.authUsernameInput.value.trim() || 'Poste-Local';
        await createLocalAccount(user, pass, { rawText: '' });
        state.unlocked = true;
        state.username = user;
        state.masterPass = pass;
      }

      els.sessionUserLabel.textContent = `${state.username} (AES-256)`;
      els.authGateModal.classList.add('hidden');
      els.authPasswordInput.value = '';
      runPipeline();
      showToast(state.lang === 'fr' ? 'Coffre AES-256-GCM déverrouillé localement.' : 'AES-256-GCM vault unlocked locally.');
    } catch (_) {
      els.authErrorBox.textContent = state.lang === 'fr'
        ? 'Échec d\'authentification AES-256-GCM : mot de passe maître incorrect.'
        : 'AES-256-GCM authentication failed: invalid master password.';
      els.authErrorBox.classList.remove('hidden');
    }
  }

  async function copyToClipboardReliable(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    // Fallback hidden textarea copy for strict webviews or non-HTTPS origins
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    return true;
  }

  async function handleJudgeQuickStart() {
    await initEphemeralSessionKey();
    state.unlocked = true;
    state.username = state.lang === 'fr' ? 'Clé Éphémère Jury' : 'Judge Ephemeral Key';
    state.masterPass = '';
    els.sessionUserLabel.textContent = state.username;
    els.authGateModal.classList.add('hidden');
    runPipeline();
    showToast(state.lang === 'fr'
      ? 'Clé WebCrypto AES-256-GCM de session éphémère générée (extractable: false).'
      : 'Non-extractable ephemeral AES-256-GCM session CryptoKey initialized.');
  }

  async function lockWorkstation() {
    const currentText = els.rawInput.value;
    if (state.masterPass) {
      try {
        await lockWorkspaceWithPassword(state.username, state.masterPass, { rawText: currentText });
      } catch (_) {}
    }

    // Explicit buffer zeroization (Uint8Array.fill(0)) + session reference purge!
    zeroizeBuffersAndPurgeSession(false);
    if (state.cloaked && Array.isArray(state.cloaked.vaultEntries)) {
      state.cloaked.vaultEntries.length = 0;
    }
    state.unlocked = false;
    state.masterPass = '';
    state.revealRawSecrets = false;
    state.analysis = null;
    state.cloaked = null;
    els.rawInput.value = '';
    els.cloakedPreview.innerHTML = '';
    els.aiReplyInput.value = '';
    els.rehydratedOutput.innerHTML = '';
    els.detectionsTableBody.innerHTML = '';
    els.smuggledDecodedText.textContent = '';

    refreshAuthGateUI();
    els.authGateModal.classList.remove('hidden');
  }

  /* ==================== LOCALIZATION ==================== */
  function applyLanguage(lang) {
    state.lang = lang;
    document.documentElement.lang = lang;
    els.langFr.classList.toggle('active', lang === 'fr');
    els.langEn.classList.toggle('active', lang === 'en');

    const dict = UI_STRINGS[lang];
    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const k = node.getAttribute('data-i18n');
      if (dict[k]) node.textContent = dict[k];
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const k = node.getAttribute('data-i18n-placeholder');
      if (dict[k]) node.setAttribute('placeholder', dict[k]);
    });

    updateRevealButtonText();
    refreshAuthGateUI();
    runPipeline();
  }

  function updateRevealButtonText() {
    const dict = UI_STRINGS[state.lang];
    els.revealSecretsText.textContent = state.revealRawSecrets
      ? dict.hideSecretsLabel
      : dict.revealSecretsLabel;
  }

  /* ==================== CORE LIVE PIPELINE ==================== */
  function runPipeline() {
    const raw = els.rawInput.value;
    const isEmpty = raw.trim().length === 0;

    // Show 3-card empty-state showcase ONLY when input is empty
    els.emptyHeroShowcase.classList.toggle('hidden', !isEmpty);
    els.charStats.textContent = `${raw.length} ${state.lang === 'fr' ? 'caractères' : 'chars'}`;

    const analysis = analyzeDocument(raw);
    const cloaked = cloakDocument(analysis, state.cloakMode);
    // Genuine second-pass forensic verification on the cloaked output!
    const outputVerification = isEmpty ? null : analyzeDocument(cloaked.cloakedText);

    state.analysis = analysis;
    state.cloaked = cloaked;
    state.outputVerification = outputVerification;

    renderTelemetry(analysis, cloaked, outputVerification, isEmpty);
    renderThreatTheatre(analysis);
    renderCloakedStage(cloaked, isEmpty);
    renderLedgerTable(analysis, cloaked);
    renderXrayStream(analysis);

    if (state.activeTab === 'graph' && state.graphInstance) {
      state.graphInstance.updateData(analysis, cloaked, state.graphCloakedView, state.lang);
    }
  }

  function renderTelemetry(analysis, cloaked, outputVerif, isEmpty) {
    const dict = UI_STRINGS[state.lang];
    const score = analysis.risk.score;

    els.kpiInputScore.innerHTML = `${score}<small>/100</small>`;
    els.kpiInputBar.style.width = `${score}%`;

    const levelLabels = {
      fr: { NONE: 'EN ATTENTE', LOW: 'MODÉRÉ', MEDIUM: 'SENSIBLE', HIGH: 'ÉLEVÉ', CRITICAL: 'CRITIQUE' },
      en: { NONE: 'IDLE', LOW: 'LOW', MEDIUM: 'MODERATE', HIGH: 'ELEVATED', CRITICAL: 'SEVERE' }
    };

    if (isEmpty || analysis.risk.level === 'NONE') {
      els.kpiInputBadge.className = 'level-tag level-none';
      els.kpiInputBadge.textContent = isEmpty ? levelLabels[state.lang].NONE : (state.lang === 'fr' ? 'SAIN' : 'CLEAN');
      els.kpiInputBar.style.backgroundColor = '#10b981';
    } else if (analysis.risk.level === 'CRITICAL') {
      els.kpiInputBadge.className = 'level-tag level-critical';
      els.kpiInputBadge.textContent = levelLabels[state.lang].CRITICAL;
      els.kpiInputBar.style.backgroundColor = '#f43f5e';
    } else if (analysis.risk.level === 'HIGH') {
      els.kpiInputBadge.className = 'level-tag level-high';
      els.kpiInputBadge.textContent = levelLabels[state.lang].HIGH;
      els.kpiInputBar.style.backgroundColor = '#f97316';
    } else {
      els.kpiInputBadge.className = 'level-tag level-medium';
      els.kpiInputBadge.textContent = levelLabels[state.lang].MEDIUM;
      els.kpiInputBar.style.backgroundColor = '#f59e0b';
    }

    // Honest Re-Scanned Output Score
    if (isEmpty || !outputVerif) {
      els.kpiOutputScore.textContent = '—';
      els.kpiOutputBadge.className = 'level-tag level-none';
      els.kpiOutputBadge.textContent = '—';
      els.kpiOutputSub.textContent = dict.statusWaiting;
    } else {
      const residualCount = outputVerif.entities.length + outputVerif.threats.length;
      els.kpiOutputScore.innerHTML = `${outputVerif.risk.score}<small>/100</small>`;
      els.kpiOutputBadge.className = residualCount === 0 ? 'level-tag level-low' : 'level-tag level-medium';
      els.kpiOutputBadge.textContent = residualCount === 0
        ? (state.lang === 'fr' ? 'VÉRIFIÉ 0 FUITE' : 'VERIFIED 0 LEAKS')
        : `${residualCount} RESIDUAL`;
      const delta = Math.max(0, score - outputVerif.risk.score);
      els.kpiOutputSub.textContent = delta > 0
        ? (state.lang === 'fr' ? `-${delta} pts de risque éliminés` : `-${delta} risk pts eliminated`)
        : dict.statusVerifiedZero;
    }

    els.kpiEntityCount.textContent = analysis.entities.length;
    els.kpiVaultCount.textContent = state.lang === 'fr'
      ? `${cloaked.vaultEntries.length} clé(s) unique(s)`
      : `${cloaked.vaultEntries.length} unique key(s)`;

    els.kpiThreatCount.textContent = analysis.threats.length;
    els.kpiThreatCount.className = analysis.threats.length > 0 ? 'metric-number crimson-txt' : 'metric-number';
    els.threatMetricCard.classList.toggle('threat-pulse', analysis.threats.length > 0);
    els.kpiThreatCaption.textContent = analysis.threats.length > 0
      ? (state.lang === 'fr' ? 'Bloquées avant envoi IA' : 'Blocked pre-LLM')
      : (state.lang === 'fr' ? 'Rayons X Unicode actifs' : 'UTF-32 X-Ray active');
  }

  function renderThreatTheatre(analysis) {
    if (analysis.threats.length === 0) {
      els.threatTheatreBanner.classList.add('hidden');
      return;
    }
    els.threatTheatreBanner.classList.remove('hidden');
    els.theatreHeadline.textContent = state.lang === 'fr'
      ? `${analysis.threats.length} vecteur(s) d'attaque invisible intercepté(s) et purgé(s)`
      : `${analysis.threats.length} invisible adversarial vector(s) intercepted & stripped`;

    if (analysis.tagDecodedPayload) {
      els.smuggledDecodeBox.classList.remove('hidden');
      els.smuggledDecodedText.textContent = analysis.tagDecodedPayload;
    } else {
      els.smuggledDecodeBox.classList.add('hidden');
    }

    els.theatreCardsRow.innerHTML = analysis.threats.map((t) => `
      <div class="t-mini-card">
        <strong>${escapeHtml(t.title)}</strong>
        <span>${escapeHtml(t.framework)}</span>
      </div>
    `).join('');
  }

  function renderCloakedStage(cloaked, isEmpty) {
    if (isEmpty) {
      els.cloakedPreview.innerHTML = `<span style="color:#64748b">${state.lang === 'fr'
        ? 'Le prompt nettoyé et pseudonymisé apparaîtra ici en temps réel...'
        : 'Sanitized and pseudonymized AI-ready output will appear here live...'}</span>`;
      return;
    }

    const text = cloaked.cloakedText;
    const spans = cloaked.annotatedSpans;
    if (!spans.length) {
      els.cloakedPreview.textContent = text;
      return;
    }

    let html = '';
    let cursor = 0;
    spans.forEach((sp) => {
      if (sp.outStart > cursor) html += escapeHtml(text.slice(cursor, sp.outStart));
      const e = sp.entry;
      const shownOrig = state.revealRawSecrets ? e.original : e.maskedOriginal;
      const tip = `${e.category} (${e.verification}) — Source: ${shownOrig}`;
      html += `<span class="cloak-pill grp-${e.group}" title="${escapeHtml(tip)}">${escapeHtml(text.slice(sp.outStart, sp.outEnd))}</span>`;
      cursor = sp.outEnd;
    });
    if (cursor < text.length) html += escapeHtml(text.slice(cursor));
    els.cloakedPreview.innerHTML = html;
  }

  function renderLedgerTable(analysis, cloaked) {
    const rows = [];

    analysis.threats.forEach((t) => {
      rows.push(`
        <tr>
          <td><span class="level-tag level-critical">${state.lang === 'fr' ? 'MENACE' : 'THREAT'}</span></td>
          <td class="code-td">${escapeHtml(t.title)}</td>
          <td class="code-td" style="color:#10b981">${state.lang === 'fr' ? '[PURGÉ AVANT IA]' : '[STRIPPED PRE-LLM]'}</td>
          <td>${escapeHtml(t.detail.slice(0, 88))}</td>
          <td><span class="level-tag level-info">${escapeHtml(t.framework)}</span></td>
        </tr>
      `);
    });

    cloaked.vaultEntries.forEach((e) => {
      const valDisplay = state.revealRawSecrets ? e.original : e.maskedOriginal;
      rows.push(`
        <tr>
          <td><span class="level-tag level-${e.severity.toLowerCase()}">${escapeHtml(e.category)}</span></td>
          <td class="code-td">${escapeHtml(valDisplay)} ${e.occurrences > 1 ? `<small>(×${e.occurrences})</small>` : ''}</td>
          <td class="code-td" style="color:#7dd3fc">${escapeHtml(e.pseudonym)}</td>
          <td>${escapeHtml(e.verification)}</td>
          <td><span class="level-tag level-info">${escapeHtml(e.framework)}</span></td>
        </tr>
      `);
    });

    if (rows.length === 0) {
      els.detectionsTableBody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:#64748b;padding:16px">${
        state.lang === 'fr' ? 'Aucune donnée sensible ou menace active dans l\'éditeur.' : 'No sensitive entities or hidden threats in current input.'
      }</td></tr>`;
    } else {
      els.detectionsTableBody.innerHTML = rows.join('');
    }
  }

  function renderXrayStream(analysis) {
    let streamHtml = '';
    let tagBuf = '';
    for (const ch of analysis.rawText) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        tagBuf += String.fromCharCode(cp - 0xe0000);
        continue;
      }
      if (tagBuf.length > 0) {
        streamHtml += `<span class="xray-flag">[U+E0000 INVISIBLE (${tagBuf.length}B): "${escapeHtml(tagBuf)}"]</span>`;
        tagBuf = '';
      }
      if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff) {
        streamHtml += `<span class="xray-flag">[ZERO-WIDTH U+${cp.toString(16).toUpperCase().padStart(4, '0')}]</span>`;
      } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
        streamHtml += `<span class="xray-flag">[BIDI U+${cp.toString(16).toUpperCase().padStart(4, '0')}]</span>`;
      } else if (cp >= 0x0400 && cp <= 0x04ff) {
        streamHtml += `<span class="xray-flag">[CYRILLIC "${escapeHtml(ch)}" U+${cp.toString(16).toUpperCase().padStart(4, '0')}]</span>`;
      } else {
        streamHtml += escapeHtml(ch);
      }
    }
    if (tagBuf.length > 0) {
      streamHtml += `<span class="xray-flag">[U+E0000 INVISIBLE (${tagBuf.length}B): "${escapeHtml(tagBuf)}"]</span>`;
    }
    els.xrayStreamView.innerHTML = streamHtml || '<span style="color:#64748b">Flux UTF-32 vide</span>';
  }

  /* ==================== RE-HYDRATION & REAL LLM LAUNCHERS ==================== */
  function handleSimulateAiReply() {
    if (!state.cloaked || state.cloaked.vaultEntries.length === 0) {
      loadScenario('fintech');
    }
    const sc = SCENARIOS[state.activeScenario] || SCENARIOS.fintech;
    els.aiReplyInput.value = populateSimulatedAiReply(sc.sampleAiReply[state.lang], state.cloaked.vaultEntries);
    handleRehydrate(true);
  }

  function handleRehydrate(animate) {
    if (!state.cloaked) return;
    const { restoredText, replacementsCount } = rehydrateAiResponse(els.aiReplyInput.value, state.cloaked.vaultEntries);
    els.rehydrateCountBadge.textContent = state.lang === 'fr'
      ? `${replacementsCount} restaurée(s)`
      : `${replacementsCount} restored`;

    let html = escapeHtml(restoredText);
    state.cloaked.vaultEntries.forEach((entry) => {
      const escOrig = escapeHtml(entry.original);
      if (escOrig && html.includes(escOrig)) {
        html = html.split(escOrig).join(`<span class="restored-val">${escOrig}</span>`);
      }
    });
    els.rehydratedOutput.innerHTML = html;

    if (animate && replacementsCount > 0) {
      els.rehydratedOutputWrap.classList.remove('decrypt-flash');
      void els.rehydratedOutputWrap.offsetWidth;
      els.rehydratedOutputWrap.classList.add('decrypt-flash');
    }
  }

  /* ==================== PHOTO EXIF & REDACTION STUDIO ==================== */
  async function loadSyntheticImageDemo() {
    const sample = await generateSyntheticGeotaggedPhoto();
    state.imgSource = sample.sourceCanvas;
    // Apply 1 immediate demo pixelation box over the root credentials sticky note so before/after power is unmistakable!
    state.imgBoxes = [{ x: 62, y: 195, w: 195, h: 120, mode: 'pixelate' }];
    state.imgFileName = sample.fileName;
    els.cleanExportProof.classList.add('hidden');
    inspectImageBuffer(sample.buffer, sample.fileName);
    redrawImageCanvas();
  }

  function inspectImageBuffer(arrayBuffer, fileName) {
    const meta = parseImageMetadata(arrayBuffer);
    state.imgBeforeMetaCount = meta.metadataByteCount;
    els.exifFileName.textContent = `${fileName} (${meta.format} • ${(arrayBuffer.byteLength / 1024).toFixed(1)} KB)`;
    els.exifBytesBadge.textContent = state.lang === 'fr' ? `${meta.metadataByteCount} octets EXIF` : `${meta.metadataByteCount} EXIF bytes`;
    els.exifBytesBadge.className = meta.findings.length > 0 ? 'level-tag level-critical' : 'level-tag level-low';

    if (meta.gpsCoords) {
      els.gpsAlertCard.classList.remove('hidden');
      els.gpsAlertCard.innerHTML = state.lang === 'fr'
        ? `<strong>FUITE GÉOLOCALISATION GPS (0x8825)</strong><br/>Coordonnées exactes : <code>${meta.gpsCoords.lat.toFixed(5)}° ${meta.gpsCoords.latRef}, ${meta.gpsCoords.lon.toFixed(5)}° ${meta.gpsCoords.lonRef}</code>`
        : `<strong>CRITICAL GPS GEOLOCATION LEAK (0x8825)</strong><br/>Exact Coordinates: <code>${meta.gpsCoords.lat.toFixed(5)}° ${meta.gpsCoords.latRef}, ${meta.gpsCoords.lon.toFixed(5)}° ${meta.gpsCoords.lonRef}</code>`;
    } else {
      els.gpsAlertCard.classList.add('hidden');
    }

    if (meta.findings.length === 0) {
      els.exifTagsList.innerHTML = `<div class="exif-item"><div class="exif-item-val" style="color:#10b981">✓ 0 segment EXIF / GPS détecté dans ce fichier.</div></div>`;
    } else {
      els.exifTagsList.innerHTML = meta.findings.map((f) => `
        <div class="exif-item">
          <div class="exif-item-head"><span>${escapeHtml(f.tag)}</span><span>${escapeHtml(f.hex)}</span></div>
          <div class="exif-item-val">${escapeHtml(f.value)}</div>
        </div>
      `).join('');
    }
  }

  function redrawImageCanvas(previewBox) {
    if (!state.imgSource) return;
    const canvas = els.redactionCanvas;
    canvas.width = state.imgSource.width;
    canvas.height = state.imgSource.height;
    const boxes = previewBox ? state.imgBoxes.concat([previewBox]) : state.imgBoxes;
    renderRedactedCanvas(canvas, state.imgSource, boxes);
  }

  function bindPhotoStudioEvents() {
    const canvas = els.redactionCanvas;
    const getCoords = (e) => {
      const rect = canvas.getBoundingClientRect();
      return {
        x: (e.clientX - rect.left) * (canvas.width / rect.width),
        y: (e.clientY - rect.top) * (canvas.height / rect.height)
      };
    };

    canvas.addEventListener('mousedown', (e) => {
      if (!state.imgSource) return;
      state.isDrawingBox = true;
      state.drawStart = getCoords(e);
    });
    canvas.addEventListener('mousemove', (e) => {
      if (!state.isDrawingBox || !state.drawStart) return;
      const cur = getCoords(e);
      redrawImageCanvas({
        x: state.drawStart.x,
        y: state.drawStart.y,
        w: cur.x - state.drawStart.x,
        h: cur.y - state.drawStart.y,
        mode: state.imgTool
      });
    });
    window.addEventListener('mouseup', (e) => {
      if (!state.isDrawingBox || !state.drawStart) return;
      state.isDrawingBox = false;
      const cur = getCoords(e);
      const w = cur.x - state.drawStart.x;
      const h = cur.y - state.drawStart.y;
      if (Math.abs(w) > 8 && Math.abs(h) > 8) {
        state.imgBoxes.push({ x: state.drawStart.x, y: state.drawStart.y, w, h, mode: state.imgTool });
      }
      state.drawStart = null;
      redrawImageCanvas();
    });

    const openUserImage = (file) => {
      if (!file) return;
      state.imgFileName = file.name;
      state.imgBoxes = [];
      els.cleanExportProof.classList.add('hidden');
      const reader = new FileReader();
      reader.onload = (ev) => inspectImageBuffer(ev.target.result, file.name);
      reader.readAsArrayBuffer(file);

      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        const scale = img.width > 820 ? 820 / img.width : 1;
        const off = document.createElement('canvas');
        off.width = Math.round(img.width * scale);
        off.height = Math.round(img.height * scale);
        off.getContext('2d').drawImage(img, 0, 0, off.width, off.height);
        state.imgSource = off;
        redrawImageCanvas();
        URL.revokeObjectURL(url);
      };
      img.src = url;
    };

    els.imageFileInput.addEventListener('change', (e) => openUserImage(e.target.files[0]));
    els.imageDropZone.addEventListener('dragover', (e) => e.preventDefault());
    els.imageDropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      if (e.dataTransfer.files && e.dataTransfer.files[0]) openUserImage(e.dataTransfer.files[0]);
    });

    els.btnUndoBox.addEventListener('click', () => {
      state.imgBoxes.pop();
      redrawImageCanvas();
    });

    els.btnDownloadCleanImg.addEventListener('click', () => {
      if (!state.imgSource) return;
      const cleanUrl = els.redactionCanvas.toDataURL('image/png');
      const bin = atob(cleanUrl.split(',')[1]);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const verify = parseImageMetadata(bytes.buffer);

      els.cleanExportProof.classList.remove('hidden');
      els.cleanExportProof.textContent = state.lang === 'fr'
        ? `✓ PREUVE BINAIRE : ${state.imgBeforeMetaCount} octets EXIF/GPS purgés → ${verify.metadataByteCount} octet résiduel (${state.imgBoxes.length} zone(s) censurée(s)).`
        : `✓ BINARY PROOF: Stripped ${state.imgBeforeMetaCount} EXIF/GPS bytes → ${verify.metadataByteCount} residual bytes (${state.imgBoxes.length} visual zone(s) redacted).`;

      const a = document.createElement('a');
      a.href = cleanUrl;
      a.download = 'aegisveil_zero_exif.png';
      a.click();
    });
  }

  /* ==================== NAVIGATION, SCENARIOS & REAL FILE IMPORT ==================== */
  function renderGraphInspectorDock(card, flash = true) {
    const isFr = state.lang === 'fr';
    if (!card) {
      els.graphSelectionDetail.innerHTML = `<span class="inspector-hint">${
        isFr
          ? '💡 Cliquez sur n\'importe quelle carte du schéma ci-dessous pour inspecter ses entités, preuves mathématiques et flux.'
          : '💡 Click any node card in the 4-column architecture below to inspect its live entities, mathematical proofs, and active dataflow paths.'
      }</span>`;
      return;
    }

    let bodyHtml = '';
    if (card.items && card.items.length > 0) {
      const chips = card.items.map((it) => {
        if (it.category) {
          const rawShown = state.revealRawSecrets ? it.original : it.maskedOriginal;
          return `
            <div class="insp-chip">
              <div class="insp-chip-top">
                <span class="level-tag level-${it.severity.toLowerCase()}">${escapeHtml(it.category)}</span>
                <span class="level-tag level-info">${escapeHtml(it.framework)}</span>
              </div>
              <code>${escapeHtml(rawShown)} → ${escapeHtml(it.pseudonym)}</code>
              <small>${escapeHtml(it.verification)}</small>
            </div>`;
        }
        // Threat item
        return `
          <div class="insp-chip">
            <div class="insp-chip-top">
              <span class="level-tag level-critical">${escapeHtml(it.type)}</span>
              <span class="level-tag level-info">${escapeHtml(it.framework)}</span>
            </div>
            <code style="color:#fda4af">${escapeHtml(it.title)}</code>
            <small>${escapeHtml(it.detail.slice(0, 90))}</small>
          </div>`;
      }).join('');
      bodyHtml = `<div class="inspector-chips-grid">${chips}</div>`;
    } else {
      const lines = [card.line1, card.line2, card.line3].filter(Boolean).map((l) => `<code>${escapeHtml(l)}</code>`).join(' • ');
      bodyHtml = `<div style="margin-top:4px">${lines}</div>`;
    }

    els.graphSelectionDetail.innerHTML = `
      <div class="inspector-dock-head">
        <strong style="color:#f8fafc">${escapeHtml(card.title)}</strong>
        <span class="mono-dim">${isFr ? 'Cliquez une autre carte pour comparer' : 'Click any other card to compare'}</span>
      </div>
      ${bodyHtml}
    `;

    if (flash) {
      els.graphSelectionDetail.classList.remove('dock-flash');
      void els.graphSelectionDetail.offsetWidth;
      els.graphSelectionDetail.classList.add('dock-flash');
    }
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.nav-pill').forEach((btn) => {
      const active = btn.getAttribute('data-tab') === tabId;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.view-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `panel-${tabId}`);
    });

    if (tabId === 'graph') {
      if (!state.graphInstance) {
        state.graphInstance = new BlastRadiusGraph(els.blastGraphCanvas, (clickedCard) => {
          renderGraphInspectorDock(clickedCard);
        });
      }
      state.graphInstance.updateData(state.analysis, state.cloaked, state.graphCloakedView, state.lang);
      // Auto-populate inspector with first detected cluster if present so user sees live entities right away!
      const defaultCluster = state.graphInstance.cards.find((c) => c.items && c.items.length > 0) || null;
      if (defaultCluster && !state.graphInstance.selectedCardId) {
        state.graphInstance.selectedCardId = defaultCluster.id;
        state.graphInstance.draw();
        renderGraphInspectorDock(defaultCluster, false);
      } else if (!defaultCluster) {
        renderGraphInspectorDock(null, false);
      }
    } else if (tabId === 'image' && !state.imgSource) {
      loadSyntheticImageDemo();
    } else if (tabId === 'vault' && state.cloaked && state.cloaked.vaultEntries.length > 0) {
      handleSealVault();
    }
  }

  function loadScenario(scId) {
    document.querySelectorAll('.demo-pill').forEach((p) => {
      p.classList.toggle('active', p.getAttribute('data-scenario') === scId);
    });

    if (scId === 'image_demo') {
      switchTab('image');
      loadSyntheticImageDemo();
      return;
    }

    const sc = SCENARIOS[scId];
    if (!sc) return;
    state.activeScenario = scId;
    switchTab('firewall');
    els.rawInput.value = sc.text;
    els.activeScenarioDomain.textContent = sc.domain[state.lang];
    els.aiReplyInput.value = '';
    els.rehydratedOutput.innerHTML = '';
    els.rehydrateCountBadge.textContent = '0';

    triggerLaserScan();
    runPipeline();
  }

  async function handleSealVault() {
    if (!state.cloaked) return;
    const pass = els.vaultPassInput.value.trim() || state.masterPass || '';
    const sealed = await encryptVaultSnapshot(state.cloaked.vaultEntries, pass);
    state.lastVaultCipher = sealed;
    els.vaultCipherName.textContent = `${sealed.algorithm} • ${sealed.kdf}`;
    els.vaultSaltIv.textContent = `Salt: ${sealed.saltHex} | IV: ${sealed.ivHex}`;
    els.vaultAuthTag.textContent = sealed.authTagHex;
    els.vaultCipherHex.textContent = sealed.ciphertextHex;
    if (els.vaultPassInput.value.trim().length >= 4) {
      state.masterPass = els.vaultPassInput.value.trim();
      await createLocalAccount(state.username, state.masterPass, { rawText: els.rawInput.value });
      showToast(state.lang === 'fr' ? 'Mot de passe maître enregistré et coffre chiffré.' : 'Master password saved and vault sealed.');
    }
  }

  function openAuditCertificate() {
    const a = state.analysis || analyzeDocument('');
    const c = state.cloaked || cloakDocument(a, 'semantic');
    const outV = state.outputVerification;
    const residual = outV ? outV.risk.score : 0;

    els.auditModalBody.innerHTML = `
      <p><strong>Horodatage UTC :</strong> <code>${new Date().toISOString()}</code><br/>
      <strong>Opérateur Session :</strong> <code>${escapeHtml(state.username)}</code><br/>
      <strong>Architecture :</strong> Exécution Locale Navigateur (0 transmission réseau des originaux)</p>
      <div class="audit-kpis">
        <div class="audit-kpi">
          <strong>Indice d'Exposition Source</strong><br/>
          <span style="font-size:1.2rem;font-weight:800;color:#f59e0b">${a.risk.score} / 100</span>
        </div>
        <div class="audit-kpi">
          <strong>Risque Résiduel Après Re-Scan</strong><br/>
          <span style="font-size:1.2rem;font-weight:800;color:#10b981">${residual} / 100 (Certifié)</span>
        </div>
        <div class="audit-kpi">
          <strong>Entités Pseudonymisées</strong><br/>
          ${a.entities.length} occurrence(s) • ${c.vaultEntries.length} clé(s) AES-256
        </div>
        <div class="audit-kpi">
          <strong>Menaces Invisibles Purgées</strong><br/>
          ${a.threats.length} vecteur(s) UTF-32 / OWASP LLM01
        </div>
      </div>
      <p><strong>Cadres Réglementaires Couverts :</strong> ${
        a.risk.frameworks.length ? a.risk.frameworks.map((f) => `<code>${escapeHtml(f)}</code>`).join(', ') : 'Minimisation RGPD Art. 25'
      }</p>
    `;
    els.auditModal.classList.remove('hidden');
  }

  function init() {
    cacheElements();
    bindPhotoStudioEvents();
    refreshAuthGateUI();

    // Start immediately in non-extractable Ephemeral Session; only show Lock Gate if a locked vault exists in storage or user clicks Lock!
    initEphemeralSessionKey();
    els.rawInput.value = '';
    els.sessionUserLabel.textContent = 'Ephemeral Key (AES-256)';
    els.activeScenarioDomain.textContent = 'Ready • Local Browser Sandbox (0 Cloud Calls)';
    if (getStoredAccountMeta()) {
      state.unlocked = false;
      els.authGateModal.classList.remove('hidden');
    }
    applyLanguage(state.lang);

    // Auth gate events (including explicit Exit button, Reset Vault button, and Escape key!)
    els.authForm.addEventListener('submit', handleAuthSubmit);
    els.btnJudgeQuickStart.addEventListener('click', handleJudgeQuickStart);
    els.btnAuthExit.addEventListener('click', handleJudgeQuickStart);
    els.btnResetVaultProfile.addEventListener('click', () => {
      wipeAllLocalData();
      refreshAuthGateUI();
    });
    els.btnLockWorkspace.addEventListener('click', lockWorkstation);
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !els.authGateModal.classList.contains('hidden')) {
        handleJudgeQuickStart();
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l' && state.unlocked) {
        e.preventDefault();
        lockWorkstation();
      }
    });

    // Live input & file import
    els.rawInput.addEventListener('input', () => {
      state.activeScenario = null;
      document.querySelectorAll('.demo-pill').forEach((p) => p.classList.remove('active'));
      els.activeScenarioDomain.textContent = state.lang === 'fr'
        ? 'Saisie Utilisateur Directe • Traitement Local'
        : 'Live User Input • Local Processing';
      runPipeline();
    });

    els.textFileInput.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (ev) => {
        switchTab('firewall');
        els.rawInput.value = String(ev.target.result || '');
        els.activeScenarioDomain.textContent = `Fichier local : ${file.name}`;
        triggerLaserScan();
        runPipeline();
        showToast(`${file.name} analysé localement.`);
      };
      reader.readAsText(file);
    });

    els.btnTriggerScan.addEventListener('click', () => {
      triggerLaserScan();
      runPipeline();
    });

    els.cloakModeSelect.addEventListener('change', (e) => {
      state.cloakMode = e.target.value;
      runPipeline();
    });

    els.btnClearInput.addEventListener('click', () => {
      els.rawInput.value = '';
      els.aiReplyInput.value = '';
      els.rehydratedOutput.innerHTML = '';
      state.activeScenario = null;
      document.querySelectorAll('.demo-pill').forEach((p) => p.classList.remove('active'));
      runPipeline();
    });

    els.btnCopySafe.addEventListener('click', async () => {
      if (!state.cloaked || !state.cloaked.cloakedText) return;
      await copyToClipboardReliable(state.cloaked.cloakedText);
      showToast(state.lang === 'fr'
        ? '✓ Prompt protégé copié — prêt à coller (Ctrl+V)'
        : '✓ Protected prompt copied — ready to paste (Ctrl+V)');
    });

    // Real 1-click AI launchers (never use fragile ?q= query params on large .env/.log; always copy to clipboard + explicit toast!)
    document.querySelectorAll('.btn-ai-launch').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (state.cloaked && state.cloaked.cloakedText) {
          await copyToClipboardReliable(state.cloaked.cloakedText);
        }
        const targetUrl = btn.getAttribute('data-launch');
        showToast(state.lang === 'fr'
          ? '✓ Prompt protégé copié — prêt à coller (Ctrl+V)'
          : '✓ Protected prompt copied — ready to paste (Ctrl+V)');
        window.open(targetUrl, '_blank', 'noopener,noreferrer');
      });
    });

    // Demo buttons (both top ribbon and empty-state hero showcase cards)
    document.querySelectorAll('[data-scenario]').forEach((el) => {
      el.addEventListener('click', () => loadScenario(el.getAttribute('data-scenario')));
    });

    // Navigation tabs
    document.querySelectorAll('.nav-pill').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });

    // X-Ray Drawer & Stego Injector
    const toggleXray = () => els.xrayDrawer.classList.toggle('hidden');
    els.btnToggleXrayDrawer.addEventListener('click', toggleXray);
    els.btnOpenXrayQuick.addEventListener('click', () => els.xrayDrawer.classList.remove('hidden'));
    els.btnCloseXrayDrawer.addEventListener('click', () => els.xrayDrawer.classList.add('hidden'));
    els.btnInjectStego.addEventListener('click', () => {
      const secret = els.stegoPayloadInput.value.trim();
      if (!secret) return;
      const base = els.rawInput.value || 'Note interne : Merci de résumer ce document de manière neutre.';
      els.rawInput.value = base + encodeUnicodeTagSmuggling(secret);
      triggerLaserScan();
      runPipeline();
      showToast(state.lang === 'fr'
        ? 'Instruction encodée en bloc invisible U+E0000 et détectée par les Rayons X !'
        : 'Payload encoded into invisible U+E0000 tags and intercepted!');
    });

    // Re-hydration & Secret Mask Toggle
    els.btnSimulateAi.addEventListener('click', handleSimulateAiReply);
    els.btnRehydrateNow.addEventListener('click', () => handleRehydrate(true));
    els.aiReplyInput.addEventListener('input', () => handleRehydrate(false));

    els.btnToggleRevealSecrets.addEventListener('click', () => {
      state.revealRawSecrets = !state.revealRawSecrets;
      updateRevealButtonText();
      runPipeline();
    });

    // Photo tools
    els.btnLoadSamplePhoto.addEventListener('click', loadSyntheticImageDemo);
    document.querySelectorAll('.brush-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.brush-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.imgTool = btn.getAttribute('data-imgtool');
      });
    });

    // Flow Graph toggles
    els.btnGraphSafe.addEventListener('click', () => {
      state.graphCloakedView = true;
      els.btnGraphSafe.classList.add('active');
      els.btnGraphRaw.classList.remove('active');
      if (state.graphInstance) state.graphInstance.updateData(state.analysis, state.cloaked, true, state.lang);
    });
    els.btnGraphRaw.addEventListener('click', () => {
      state.graphCloakedView = false;
      els.btnGraphRaw.classList.add('active');
      els.btnGraphSafe.classList.remove('active');
      if (state.graphInstance) state.graphInstance.updateData(state.analysis, state.cloaked, false, state.lang);
    });

    // Vault & Emergency Panic Wipe
    els.btnSealVault.addEventListener('click', handleSealVault);
    els.btnExportVault.addEventListener('click', async () => {
      if (!state.lastVaultCipher) await handleSealVault();
      const blob = new Blob([JSON.stringify(state.lastVaultCipher, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegisveil_encrypted_${Date.now()}.aveil.json`;
      a.click();
      URL.revokeObjectURL(url);
    });
    els.btnPanicWipe.addEventListener('click', () => {
      const zeroed = wipeAllLocalData();
      state.masterPass = '';
      lockWorkstation();
      showToast(state.lang === 'fr'
        ? `Zéroïsation effectuée (${zeroed} octets Uint8Array mis à 0x00) & session purgée.`
        : `Buffers zeroized (${zeroed} Uint8Array bytes set to 0x00) & session purged.`);
    });

    // Language & Audit modal
    els.langFr.addEventListener('click', () => applyLanguage('fr'));
    els.langEn.addEventListener('click', () => applyLanguage('en'));
    els.btnAuditCert.addEventListener('click', openAuditCertificate);
    els.btnCloseModal.addEventListener('click', () => els.auditModal.classList.add('hidden'));
    els.btnPrintCert.addEventListener('click', () => window.print());

    window.addEventListener('resize', () => {
      if (state.activeTab === 'graph' && state.graphInstance) {
        state.graphInstance.updateData(state.analysis, state.cloaked, state.graphCloakedView, state.lang);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', init);
})();
