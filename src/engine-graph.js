/**
 * AegisVeil v2.0 — Clean 4-Column Architectural Dataflow & Correlation Diagram
 * Zero overlapping labels! Crisp structured swimlanes with animated data packets:
 *   Column 1: Source Payload
 *   Column 2: Detected Vector Clusters (Identity, Financial, Secrets/Infra, Threats)
 *   Column 3: AegisVeil Local Security Gate (Active vs Bypassed)
 *   Column 4: Downstream Cloud / Compliance Outcome
 */
(function (global) {
  'use strict';

  const PALETTE = {
    IDENTITY: '#38bdf8',
    FINANCIAL: '#f59e0b',
    SECRET: '#f43f5e',
    INFRA: '#a78bfa',
    THREAT: '#ff2e63',
    SAFE: '#10b981',
    MUTED: '#64748b'
  };

  class BlastRadiusGraph {
    constructor(canvas, onClusterSelect) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d');
      this.onClusterSelect = onClusterSelect || null;
      this.cloakedView = true;
      this.analysis = null;
      this.cloakedResult = null;
      this.cards = [];
      this.hoveredCard = null;
      this.selectedGroup = null;
      this.phase = 0;
      this.animFrame = null;
      this._bindEvents();
    }

    _bindEvents() {
      const getPos = (e) => {
        const rect = this.canvas.getBoundingClientRect();
        const scaleX = this.width ? (this.width / (rect.width || this.width)) : 1;
        const scaleY = this.height ? (this.height / (rect.height || this.height)) : 1;
        return {
          x: (e.clientX - rect.left) * scaleX,
          y: (e.clientY - rect.top) * scaleY
        };
      };

      const hitCard = (pos) => {
        for (let i = 0; i < this.cards.length; i++) {
          const c = this.cards[i];
          if (pos.x >= c.x && pos.x <= c.x + c.w && pos.y >= c.y && pos.y <= c.y + c.h) {
            return c;
          }
        }
        return null;
      };

      this.canvas.addEventListener('mousemove', (e) => {
        const hit = hitCard(getPos(e));
        if (hit !== this.hoveredCard) {
          this.hoveredCard = hit;
          this.canvas.style.cursor = hit ? 'pointer' : 'default';
          this.draw();
        }
      });

      this.canvas.addEventListener('click', (e) => {
        const hit = hitCard(getPos(e));
        if (hit) {
          this.selectedCardId = (this.selectedCardId === hit.id) ? null : hit.id;
          if (this.onClusterSelect) {
            this.onClusterSelect(this.selectedCardId ? hit : null);
          }
          this.draw();
        }
      });
    }

    updateData(analysis, cloakedResult, isCloakedView, lang) {
      this.analysis = analysis;
      this.cloakedResult = cloakedResult;
      this.cloakedView = Boolean(isCloakedView);
      this.lang = lang || 'en';
      this._layout();
      this._startPulseLoop();
    }

    _layout() {
      const parentW = this.canvas.parentElement
        ? this.canvas.parentElement.getBoundingClientRect().width
        : 1080;
      const w = Math.max(760, Math.floor(parentW));

      // Group detected items cleanly into up to 5 non-overlapping cluster cards
      const entries = (this.cloakedResult && this.cloakedResult.vaultEntries) || [];
      const threats = (this.analysis && this.analysis.threats) || [];

      const clusters = [];
      const byGroup = { IDENTITY: [], FINANCIAL: [], SECRET: [], INFRA: [] };
      entries.forEach((e) => {
        if (!byGroup[e.group]) byGroup[e.group] = [];
        byGroup[e.group].push(e);
      });

      const isFr = this.lang === 'fr';
      const metaDefs = [
        { key: 'THREAT', title: isFr ? 'Menaces Unicode & Prompts' : 'Unicode & Prompt Threats', items: threats, color: PALETTE.THREAT },
        { key: 'SECRET', title: isFr ? 'Secrets API, DB & JWT' : 'API, DB & JWT Secrets', items: byGroup.SECRET, color: PALETTE.SECRET },
        { key: 'FINANCIAL', title: isFr ? 'Flux Bancaires (IBAN / Luhn)' : 'Financial Flows (IBAN / Luhn)', items: byGroup.FINANCIAL, color: PALETTE.FINANCIAL },
        { key: 'IDENTITY', title: isFr ? 'Identités & PII (RGPD)' : 'Identity & PII (GDPR)', items: byGroup.IDENTITY, color: PALETTE.IDENTITY },
        { key: 'INFRA', title: isFr ? 'Topologie Réseau & IPv4' : 'Network & IPv4 Topology', items: byGroup.INFRA, color: PALETTE.INFRA }
      ];

      metaDefs.forEach((def) => {
        if (def.items && def.items.length > 0) {
          clusters.push(def);
        }
      });

      const rowCount = Math.max(3, clusters.length);
      const h = Math.max(390, 95 + rowCount * 76);
      const dpr = window.devicePixelRatio || 1;

      this.width = w;
      this.height = h;
      this.canvas.width = w * dpr;
      this.canvas.height = h * dpr;
      this.canvas.style.width = w + 'px';
      this.canvas.style.height = h + 'px';
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      this.cards = [];
      const padX = 22;
      const colGap = 36;
      const colW = Math.floor((w - padX * 2 - colGap * 3) / 4);

      const x1 = padX;
      const x2 = x1 + colW + colGap;
      const x3 = x2 + colW + colGap;
      const x4 = x3 + colW + colGap;
      this.colHeaders = [
        { x: x1, w: colW, label: isFr ? '1. ENTRÉE LOCALE' : '1. LOCAL INPUT' },
        { x: x2, w: colW, label: isFr ? '2. VECTEURS DÉTECTÉS' : '2. DETECTED VECTORS' },
        { x: x3, w: colW, label: isFr ? '3. PARE-FEU AEGISVEIL' : '3. AEGISVEIL SHIELD' },
        { x: x4, w: colW, label: isFr ? '4. IMPACT & CLOUD IA' : '4. CLOUD AI & COMPLIANCE' }
      ];

      const score = this.analysis ? this.analysis.risk.score : 0;
      const charLen = this.analysis ? this.analysis.rawText.length : 0;

      // Column 1: Source Document Card
      const srcCard = {
        id: 'SRC',
        col: 1,
        x: x1,
        y: Math.round(h / 2 - 44),
        w: colW,
        h: 88,
        color: score > 0 ? '#38bdf8' : PALETTE.MUTED,
        title: charLen > 0 ? (isFr ? 'Payload Brut Utilisateur' : 'Raw User Payload') : (isFr ? 'Aucun document actif' : 'No Active Document'),
        line1: isFr ? `${charLen} caractères analysés` : `${charLen} characters scanned`,
        line2: isFr ? `Indice d'exposition : ${score}/100` : `Exposure Index: ${score}/100`
      };
      this.cards.push(srcCard);

      // Column 2: Cluster Cards (strictly spaced vertically — zero overlap!)
      const clusterCards = [];
      if (clusters.length === 0) {
        const emptyCluster = {
          id: 'CL_NONE',
          col: 2,
          x: x2,
          y: Math.round(h / 2 - 34),
          w: colW,
          h: 68,
          color: PALETTE.SAFE,
          title: isFr ? '0 Vecteur Sensible' : '0 Sensitive Vectors',
          line1: isFr ? 'Aucune donnée personnelle' : 'Zero PII or credentials',
          line2: isFr ? 'Aucune injection détectée' : 'Zero hidden injections'
        };
        this.cards.push(emptyCluster);
        clusterCards.push(emptyCluster);
      } else {
        const totalStackH = clusters.length * 64 + (clusters.length - 1) * 12;
        let startY = Math.max(56, Math.round((h - totalStackH) / 2));
        clusters.forEach((cl) => {
          const sampleTxt = cl.key === 'THREAT'
            ? cl.items.map((t) => t.type.replace(/_/g, ' ')).slice(0, 2).join(', ')
            : cl.items.map((i) => i.category).filter((v, idx, arr) => arr.indexOf(v) === idx).join(', ');
          const cCard = {
            id: 'CL_' + cl.key,
            col: 2,
            groupKey: cl.key,
            items: cl.items,
            selectable: true,
            x: x2,
            y: startY,
            w: colW,
            h: 64,
            color: cl.color,
            title: `${cl.title} (${cl.items.length})`,
            line1: `Types: ${sampleTxt}`,
            line2: isFr ? 'Cliquer pour inspecter' : 'Click to inspect entities'
          };
          this.cards.push(cCard);
          clusterCards.push(cCard);
          startY += 76;
        });
      }

      // Column 3: Firewall Gate Card
      const gateCard = {
        id: 'GATE',
        col: 3,
        x: x3,
        y: Math.round(h / 2 - 58),
        w: colW,
        h: 116,
        color: this.cloakedView ? PALETTE.SAFE : PALETTE.SECRET,
        title: this.cloakedView ? (isFr ? 'Bouclier Local ACTIF' : 'Local Shield ACTIVE') : (isFr ? 'Pare-feu DÉSACTIVÉ' : 'Firewall BYPASSED'),
        line1: this.cloakedView ? (isFr ? '✓ Purge UTF-32 U+E0000' : '✓ UTF-32 U+E0000 Stripped') : (isFr ? '✕ Fuites envoyées en clair' : '✕ Raw PII leaked to cloud'),
        line2: this.cloakedView ? (isFr ? '✓ Jumeaux Sémantiques' : '✓ Semantic Twins Applied') : (isFr ? '✕ Secrets exposés au Cloud' : '✕ Live secrets exposed'),
        line3: this.cloakedView ? (isFr ? '✓ Coffre AES-256-GCM' : '✓ AES-256-GCM Vaulted') : (isFr ? '✕ Corrélation directe PII' : '✕ Direct correlation breach')
      };
      this.cards.push(gateCard);

      // Column 4: Outcome Cards
      const outCards = [];
      if (this.cloakedView) {
        const o1 = {
          id: 'OUT_LLM',
          col: 4,
          x: x4,
          y: Math.round(h / 2 - 82),
          w: colW,
          h: 72,
          color: PALETTE.SAFE,
          title: isFr ? 'IA Externe (ChatGPT / Claude)' : 'External AI (ChatGPT / Claude)',
          line1: isFr ? 'Ne reçoit que les pseudonymes' : 'Receives synthetic twins only',
          line2: isFr ? 'Logique métier 100 % préservée' : '100% logical context preserved'
        };
        const o2 = {
          id: 'OUT_COMP',
          col: 4,
          x: x4,
          y: Math.round(h / 2 + 10),
          w: colW,
          h: 72,
          color: '#38bdf8',
          title: isFr ? 'Conformité RGPD / OWASP' : 'GDPR / OWASP Compliance',
          line1: isFr ? 'Risque résiduel vérifié : 0/100' : 'Verified residual risk: 0/100',
          line2: isFr ? 'Ré-hydratation locale réversible' : '1-click local re-hydration'
        };
        this.cards.push(o1, o2);
        outCards.push(o1, o2);
      } else {
        const o1 = {
          id: 'OUT_BREACH1',
          col: 4,
          x: x4,
          y: Math.round(h / 2 - 82),
          w: colW,
          h: 72,
          color: PALETTE.SECRET,
          title: isFr ? 'Exposition Cloud Externe' : 'External Cloud Exposure',
          line1: isFr ? `${entries.length} données réelles transmises` : `${entries.length} raw secrets transmitted`,
          line2: isFr ? 'Fuite RGPD / PCI-DSS / SOC2' : 'GDPR / PCI-DSS / SOC2 Breach'
        };
        const o2 = {
          id: 'OUT_BREACH2',
          col: 4,
          x: x4,
          y: Math.round(h / 2 + 10),
          w: colW,
          h: 72,
          color: threats.length > 0 ? PALETTE.THREAT : PALETTE.FINANCIAL,
          title: threats.length > 0 ? (isFr ? 'Détournement Prompt LLM' : 'LLM Prompt Hijack') : (isFr ? 'Corrélation d\'Identité' : 'Identity Correlation'),
          line1: threats.length > 0 ? `${threats.length} OWASP LLM01 vectors` : (isFr ? 'Croisement PII + Infrastructure' : 'PII + Infrastructure linkage'),
          line2: isFr ? 'Risque de compromission directe' : 'Direct compromise blast radius'
        };
        this.cards.push(o1, o2);
        outCards.push(o1, o2);
      }

      // Build clean Bezier links
      this.links = [];
      clusterCards.forEach((cc) => {
        this.links.push({ from: srcCard, to: cc, color: cc.color });
        this.links.push({ from: cc, to: gateCard, color: cc.color });
      });
      outCards.forEach((oc) => {
        this.links.push({
          from: gateCard,
          to: oc,
          color: this.cloakedView ? PALETTE.SAFE : PALETTE.SECRET
        });
      });
    }

    _startPulseLoop() {
      if (this.animFrame) cancelAnimationFrame(this.animFrame);
      let frames = 0;
      const tick = () => {
        this.phase = (this.phase + 0.012) % 1;
        this.draw();
        frames++;
        // Animate smoothly for 6 seconds on state change to save battery/CPU while looking alive
        if (frames < 360) {
          this.animFrame = requestAnimationFrame(tick);
        } else {
          this.animFrame = null;
        }
      };
      this.animFrame = requestAnimationFrame(tick);
    }

    draw() {
      const ctx = this.ctx;
      const w = this.width;
      const h = this.height;
      ctx.clearRect(0, 0, w, h);

      // Subtle architectural grid lines
      ctx.strokeStyle = 'rgba(148, 163, 184, 0.05)';
      ctx.lineWidth = 1;
      for (let gx = 40; gx < w; gx += 40) {
        ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, h); ctx.stroke();
      }
      for (let gy = 40; gy < h; gy += 40) {
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(w, gy); ctx.stroke();
      }

      // Column Swimlane Headers
      (this.colHeaders || []).forEach((ch) => {
        ctx.fillStyle = 'rgba(15, 23, 42, 0.75)';
        ctx.beginPath();
        ctx.roundRect(ch.x, 12, ch.w, 26, 6);
        ctx.fill();
        ctx.fillStyle = '#94a3b8';
        ctx.font = '700 10.5px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillText(ch.label, ch.x + ch.w / 2, 29);
      });

      // Bezier Conduits + Moving Flow Particles (highlight paths connected to selected card!)
      (this.links || []).forEach((lnk, idx) => {
        const hasSel = Boolean(this.selectedCardId);
        const isConnected = !hasSel || lnk.from.id === this.selectedCardId || lnk.to.id === this.selectedCardId;

        const sx = lnk.from.x + lnk.from.w;
        const sy = lnk.from.y + lnk.from.h / 2;
        const tx = lnk.to.x;
        const ty = lnk.to.y + lnk.to.h / 2;
        const cpOffset = (tx - sx) * 0.52;

        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.bezierCurveTo(sx + cpOffset, sy, tx - cpOffset, ty, tx, ty);
        ctx.strokeStyle = isConnected ? (hasSel ? lnk.color + 'cc' : lnk.color + '55') : lnk.color + '18';
        ctx.lineWidth = (hasSel && isConnected) ? 3 : 2;
        ctx.stroke();

        if (isConnected) {
          const t = (this.phase + idx * 0.17) % 1;
          const mt = 1 - t;
          const c1x = sx + cpOffset, c1y = sy;
          const c2x = tx - cpOffset, c2y = ty;
          const px = mt * mt * mt * sx + 3 * mt * mt * t * c1x + 3 * mt * t * t * c2x + t * t * t * tx;
          const py = mt * mt * mt * sy + 3 * mt * mt * t * c1y + 3 * mt * t * t * c2y + t * t * t * ty;

          ctx.beginPath();
          ctx.arc(px, py, (hasSel && isConnected) ? 4.2 : 3.2, 0, Math.PI * 2);
          ctx.fillStyle = lnk.color;
          ctx.fill();
        }
      });

      // Node Cards (Crisp, non-overlapping, glowing selection state)
      (this.cards || []).forEach((c) => {
        const isHov = c === this.hoveredCard;
        const isSel = c.id === this.selectedCardId;

        ctx.save();
        if (isSel) {
          ctx.shadowColor = c.color;
          ctx.shadowBlur = 18;
        }
        ctx.fillStyle = isSel ? 'rgba(22, 38, 68, 0.98)' : (isHov ? 'rgba(19, 32, 58, 0.96)' : 'rgba(11, 19, 35, 0.93)');
        ctx.strokeStyle = isSel || isHov ? c.color : c.color + '66';
        ctx.lineWidth = isSel ? 2.4 : (isHov ? 1.8 : 1.1);
        ctx.beginPath();
        ctx.roundRect(c.x, c.y, c.w, c.h, 9);
        ctx.fill();
        ctx.stroke();
        ctx.shadowBlur = 0;

        // Left Color Accent Bar
        ctx.fillStyle = c.color;
        ctx.beginPath();
        ctx.roundRect(c.x, c.y, 4.5, c.h, [9, 0, 0, 9]);
        ctx.fill();

        // Clip text strictly inside card width
        ctx.beginPath();
        ctx.rect(c.x + 12, c.y + 4, c.w - 20, c.h - 8);
        ctx.clip();

        ctx.textAlign = 'left';
        ctx.fillStyle = '#f8fafc';
        ctx.font = '700 12px "Plus Jakarta Sans", sans-serif';
        ctx.fillText(c.title, c.x + 14, c.y + 21);

        ctx.fillStyle = '#cbd5e1';
        ctx.font = '500 11px "JetBrains Mono", monospace';
        if (c.line1) ctx.fillText(c.line1, c.x + 14, c.y + 39);

        ctx.fillStyle = '#94a3b8';
        ctx.font = '400 10.5px "Plus Jakarta Sans", sans-serif';
        if (c.line2) ctx.fillText(c.line2, c.x + 14, c.y + 55);
        if (c.line3) {
          ctx.fillStyle = '#6ee7b7';
          ctx.fillText(c.line3, c.x + 14, c.y + 73);
        }
        ctx.restore();
      });
    }
  }

  global.AegisGraph = { BlastRadiusGraph };
})(typeof window !== 'undefined' ? window : globalThis);
