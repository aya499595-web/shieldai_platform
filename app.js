/* CyberAI Shield — Application Controller, UI Views, Threat DNA Radar, Reports & Cyber Immunity Lab */
(function () {
  'use strict';

  const STORAGE_USER_KEY = 'cyberai_user_v1';
  const STORAGE_HISTORY_KEY = 'cyberai_history_v1';
  const STORAGE_IMMUNITY_KEY = 'cyberai_immunity_v1';

  const state = {
    view: 'landing', // 'landing' | 'auth' | 'dashboard'
    authMode: 'login', // 'login' | 'register'
    dashTab: 'links-files', // 'links-files' | 'media' | 'lab' | 'advisor' | 'history'
    user: null,
    history: [],
    lastLinksFilesResult: null,
    lastMediaResult: null,
    lastScan: null,
    immunityScore: 60,
    quizIndex: 0,
    quizCorrect: 0,
    quizFinished: false,
    chatOpen: false,
    chatMessages: [
      {
        role: 'bot',
        text: 'أهلاً بك في المستشار الأمني الذكي! 🛡️\nاسألني عن: إيه هو الهاك؟ إزاي أتفاداه؟ إزاي أوعي نفسي؟ أو اسألني عن أي فحص عملته في المنصة.'
      }
    ]
  };

  function safeGet(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function safeSet(key, val) {
    try {
      localStorage.setItem(key, JSON.stringify(val));
    } catch (_) {}
  }

  function showToast(msg) {
    const el = document.getElementById('toastBox');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /* Threat DNA 5-Axis SVG Radar */
  function renderRadarSvg(dna) {
    const vals = dna || [80, 80, 80, 20, 80];
    const labels = ['الأمان العام', 'نظافة الأكواد', 'أصالة بشرية', 'مؤشر الخطر', 'تطابق البنية'];
    const cx = 110, cy = 105, rMax = 68;
    const angles = vals.map((_, i) => (-Math.PI / 2) + (i * 2 * Math.PI) / 5);

    const gridPolys = [0.33, 0.66, 1].map((scale) => {
      const pts = angles.map((a) => `${(cx + Math.cos(a) * rMax * scale).toFixed(1)},${(cy + Math.sin(a) * rMax * scale).toFixed(1)}`).join(' ');
      return `<polygon points="${pts}" fill="none" stroke="rgba(148,163,184,0.22)" stroke-width="1"/>`;
    }).join('');

    const dataPts = vals.map((v, i) => {
      const r = (Math.max(10, Math.min(100, v)) / 100) * rMax;
      return `${(cx + Math.cos(angles[i]) * r).toFixed(1)},${(cy + Math.sin(angles[i]) * r).toFixed(1)}`;
    }).join(' ');

    const labelNodes = angles.map((a, i) => {
      const lx = cx + Math.cos(a) * (rMax + 20);
      const ly = cy + Math.sin(a) * (rMax + 16);
      return `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#94a3b8" font-size="9.5" text-anchor="middle" dominant-baseline="middle">${labels[i]}</text>`;
    }).join('');

    return `<svg viewBox="0 0 220 210" width="210" height="200" aria-label="Threat DNA Radar">
      ${gridPolys}
      <polygon points="${dataPts}" fill="rgba(6,182,212,0.24)" stroke="#06b6d4" stroke-width="2"/>
      ${labelNodes}
    </svg>`;
  }

  function renderResultCard(res, containerId, isMedia) {
    const el = document.getElementById(containerId);
    if (!el || !res) return;

    const hackColor = res.hackScore >= 60 ? '#ef4444' : res.hackScore >= 28 ? '#f59e0b' : '#10b981';
    const aiSection =
      res.aiScore !== null && res.aiScore !== undefined
        ? `<div class="meter-box">
             <div class="stat-label">نسبة استخدام الذكاء الاصطناعي (AI)</div>
             <div class="stat-val text-violet">${res.aiScore}%</div>
             <div class="progress-track"><div class="progress-fill" style="width:${res.aiScore}%;background:linear-gradient(90deg,#7c3aed,#06b6d4);"></div></div>
             <div style="font-size:0.8rem;color:var(--text-secondary);">${res.aiScore >= 60 ? 'محتوى مرجح توليده بالـ AI' : res.aiScore >= 30 ? 'مؤشرات متوسطة لتدخل AI' : 'أصالة بشرية مرتفعة'}</div>
           </div>`
        : `<div class="meter-box">
             <div class="stat-label">تحليل الـ AI</div>
             <div class="stat-val" style="font-size:1.1rem;color:var(--text-secondary);">مخصص للـ PDF والصور والفيديو</div>
             <div style="font-size:0.8rem;color:var(--text-muted);margin-top:8px;">الفحص الحالي يركز على كشف التهكير والتصيد.</div>
           </div>`;

    const indicatorsHtml = (res.indicators || [])
      .map((ind) => {
        const cls = ind.level === 'danger' ? 'badge-danger' : ind.level === 'warn' ? 'badge-warn' : 'badge-safe';
        const lbl = ind.level === 'danger' ? 'خطر' : ind.level === 'warn' ? 'تنبيه' : 'سليم';
        return `<div class="indicator-item">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;">
            <strong>${escapeHtml(ind.title)}</strong>
            <span class="badge ${cls}">${lbl}</span>
          </div>
          <div style="color:var(--text-secondary);font-size:0.83rem;">${escapeHtml(ind.detail)}</div>
        </div>`;
      })
      .join('');

    const mediaPreviewHtml = isMedia
      ? `<div class="media-forensic-box">
           <div class="media-frame">
             <div style="font-size:0.8rem;color:var(--text-secondary);margin-bottom:6px;">معاينة العنصر المفحوص</div>
             ${
               res.category === 'image' && res.previewUrl
                 ? `<img src="${res.previewUrl}" alt="صورة مفحوصة">`
                 : res.category === 'video' && res.previewUrl
                 ? `<video src="${res.previewUrl}" controls></video>`
                 : `<div style="padding:36px 10px;color:var(--text-muted);">معاينة نموذج فحص افتراضي</div>`
             }
           </div>
           <div class="media-frame">
             <div style="font-size:0.8rem;color:var(--text-secondary);margin-bottom:6px;">خريطة التباين الجنائي للبكسل (Forensic Map)</div>
             <canvas id="elaCanvas_${containerId}" style="width:100%;max-height:200px;background:#070d1a;"></canvas>
           </div>
         </div>`
      : '';

    el.innerHTML = `
      <div class="result-panel">
        <div class="card-header">
          <div>
            <span class="badge ${res.status.badge}">${res.status.label}</span>
            <h3 style="margin-top:8px;word-break:break-all;">${escapeHtml(res.targetName)}</h3>
            <div class="mono" style="font-size:0.76rem;color:var(--text-muted);margin-top:2px;">SHA-256 / ID: ${escapeHtml(res.hash || res.id)}</div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-primary btn-sm" data-action="export-report" data-scan-id="${res.id}">📄 تصدير تقرير رسمي</button>
            <button class="btn btn-outline btn-sm" data-action="ask-bot-scan">🤖 اسأل المستشار عن النتيجة</button>
          </div>
        </div>

        <p style="margin-bottom:16px;color:var(--text-secondary);">${escapeHtml(res.summary)}</p>

        <div class="result-top">
          <div class="meters-row">
            <div class="meter-box">
              <div class="stat-label">احتمالية التهكير / الخطر الأمني</div>
              <div class="stat-val" style="color:${hackColor};">${res.hackScore}%</div>
              <div class="progress-track"><div class="progress-fill" style="width:${res.hackScore}%;background:${hackColor};"></div></div>
              <div style="font-size:0.8rem;color:var(--text-secondary);">${res.hackScore >= 60 ? 'تهديد مرتفع — لا تفتحه' : res.hackScore >= 28 ? 'توجد مؤشرات مريبة' : 'آمن للاستخدام'}</div>
            </div>
            ${aiSection}
          </div>
          <div style="display:flex;flex-direction:column;align-items:center;">
            <div style="font-size:0.82rem;color:var(--text-secondary);margin-bottom:4px;">بصمة الثقة الجنائية (Threat DNA)</div>
            ${renderRadarSvg(res.dna)}
          </div>
        </div>

        ${mediaPreviewHtml}

        <h4 style="margin:18px 0 8px;">المؤشرات الجنائية المفصلة</h4>
        <div class="indicators-list">${indicatorsHtml}</div>

        <div style="margin-top:16px;padding:12px 14px;background:rgba(6,182,212,0.08);border-radius:10px;border:1px solid rgba(6,182,212,0.2);">
          <strong class="text-cyan">التوصيات الأمنية:</strong>
          <ul style="margin:6px 20px 0 0;color:var(--text-secondary);font-size:0.9rem;">
            ${(res.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('')}
          </ul>
        </div>
      </div>
    `;
  }

  function recordScan(res, slot) {
    state.lastScan = res;
    if (slot === 'links-files') state.lastLinksFilesResult = res;
    if (slot === 'media') state.lastMediaResult = res;
    state.history.unshift(res);
    if (state.history.length > 30) state.history.pop();
    safeSet(STORAGE_HISTORY_KEY, state.history);
    updateStatsBar();
    renderHistoryTable();
  }

  function updateStatsBar() {
    const totalEl = document.getElementById('statTotal');
    const hackedEl = document.getElementById('statHacked');
    const aiAvgEl = document.getElementById('statAiAvg');
    const immEl = document.getElementById('statImmunity');
    if (!totalEl) return;

    totalEl.textContent = state.history.length;
    hackedEl.textContent = state.history.filter((h) => h.hackScore >= 60).length;
    const aiItems = state.history.filter((h) => typeof h.aiScore === 'number');
    const avg = aiItems.length ? Math.round(aiItems.reduce((s, a) => s + a.aiScore, 0) / aiItems.length) : 0;
    aiAvgEl.textContent = avg + '%';
    immEl.textContent = state.immunityScore + '%';
  }

  function renderHistoryTable() {
    const body = document.getElementById('historyTableBody');
    if (!body) return;
    if (!state.history.length) {
      body.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:24px;">لا توجد فحوصات مسجلة بعد. ابدأ بفحص رابط أو ملف أو صورة!</td></tr>';
      return;
    }
    body.innerHTML = state.history
      .map(
        (item) => `
      <tr>
        <td><strong>${escapeHtml(item.targetName.slice(0, 42))}</strong></td>
        <td><span class="badge badge-cyan">${item.category.toUpperCase()}</span></td>
        <td><span class="badge ${item.status.badge}">${item.hackScore}% (${item.status.key === 'safe' ? 'آمن' : item.status.key === 'suspicious' ? 'مشبوه' : 'متهكر'})</span></td>
        <td>${item.aiScore !== null && item.aiScore !== undefined ? item.aiScore + '%' : '—'}</td>
        <td style="font-size:0.82rem;color:var(--text-secondary);">${new Date(item.timestamp).toLocaleString('ar-EG')}</td>
        <td><button class="btn btn-outline btn-sm" data-action="export-report" data-scan-id="${item.id}">تقرير</button></td>
      </tr>`
      )
      .join('');
  }

  /* Official Report Modal */
  function openReportModal(scanId) {
    const item = state.history.find((h) => h.id === scanId) || state.lastScan;
    if (!item) {
      showToast('لا يوجد فحص لتصديره حالياً');
      return;
    }
    const modal = document.getElementById('reportModal');
    const content = document.getElementById('reportContent');
    content.innerHTML = `
      <div style="border-bottom:1px solid var(--border-subtle);padding-bottom:14px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div>
          <div style="font-size:0.82rem;color:var(--accent-cyan);font-weight:700;">منصة درع الذكاء — CyberAI Shield</div>
          <h2 style="margin-top:4px;">تقرير الفحص الأمني وكشف الذكاء الاصطناعي</h2>
        </div>
        <div style="text-align:left;font-size:0.82rem;color:var(--text-secondary);">
          <div>رقم المرجع: <span class="mono">${item.id}</span></div>
          <div>التاريخ: ${new Date(item.timestamp).toLocaleString('ar-EG')}</div>
          <div>المستخدم: ${escapeHtml(state.user ? state.user.name : 'مستخدم المنصة')}</div>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px;">
        <div class="stat-card"><div class="stat-label">العنصر المفحوص</div><div style="font-weight:700;word-break:break-all;margin-top:4px;">${escapeHtml(item.targetName)}</div></div>
        <div class="stat-card"><div class="stat-label">درجة التهكير / الخطر</div><div class="stat-val" style="font-size:1.35rem;">${item.hackScore}%</div></div>
        <div class="stat-card"><div class="stat-label">نسبة الذكاء الاصطناعي</div><div class="stat-val text-violet" style="font-size:1.35rem;">${item.aiScore !== null && item.aiScore !== undefined ? item.aiScore + '%' : 'غير منطبق'}</div></div>
        <div class="stat-card"><div class="stat-label">الحكم النهائي</div><div style="margin-top:6px;"><span class="badge ${item.status.badge}">${item.status.label}</span></div></div>
      </div>

      <p style="margin-bottom:12px;"><strong>الملخص التنفيذي:</strong> ${escapeHtml(item.summary)}</p>
      <p class="mono" style="font-size:0.78rem;color:var(--text-secondary);margin-bottom:14px;">SHA-256 / Signature: ${escapeHtml(item.hash || 'N/A')}</p>

      <h4 style="margin-bottom:8px;">تفاصيل الفحص الجنائي:</h4>
      <ul style="margin:0 20px 16px 0;color:var(--text-secondary);">
        ${(item.indicators || []).map((i) => `<li style="margin-bottom:5px;"><strong>${escapeHtml(i.title)}:</strong> ${escapeHtml(i.detail)}</li>`).join('')}
      </ul>

      <h4 style="margin-bottom:8px;">التوصيات المعتمدة:</h4>
      <ul style="margin:0 20px 0 0;color:var(--text-secondary);">
        ${(item.recommendations || []).map((r) => `<li style="margin-bottom:4px;">${escapeHtml(r)}</li>`).join('')}
      </ul>
    `;
    modal.dataset.currentId = item.id;
    modal.classList.remove('hidden');
  }

  function downloadJsonReport() {
    const modal = document.getElementById('reportModal');
    const item = state.history.find((h) => h.id === modal.dataset.currentId) || state.lastScan;
    if (!item) return;
    const blob = new Blob([JSON.stringify(item, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `CyberAI_Report_${item.id}.json`;
    a.click();
    showToast('تم تحميل التقرير بصيغة JSON بنجاح');
  }

  /* Cyber Immunity Lab Quiz */
  const QUIZ_QUESTIONS = [
    {
      q: 'وصلك ملف فاتورة باسم invoice_2026.pdf.exe، ما التصرف الصحيح؟',
      options: ['فتحه فوراً لأنه PDF', 'حذفه فوراً لأنه ملف تنفيذي متنكر بامتداد مزدوج', 'إرساله لصديق لتجربته'],
      correct: 1,
      explain: 'الامتداد الأخير (.exe) هو الذي يحدد نوع الملف الفعلي، وهو أسلوب شائع لاختراق الأجهزة.'
    },
    {
      q: 'ما العلامة الأبرز في رابط التصيد الاحتيالي (Phishing)؟',
      options: ['يبدأ بـ https ويطابق اسم الشركة الرسمي', 'يحتوي على xn-- أو IP مباشر أو كلمات استعجال مثل verify-bank', 'لا يحتوي على علامات استفهام'],
      correct: 1,
      explain: 'المهاجمون يستخدمون تشابه الحروف xn-- أو عناوين IP أو نطاقات فرعية مضللة.'
    },
    {
      q: 'كيف تكتشف صورة مولدة بالذكاء الاصطناعي بشكل مبدئي؟',
      options: ['فحص غياب بيانات الكاميرا EXIF ونعومة البكسلات وتوقيعات مثل Midjourney/C2PA', 'لون الخلفية أزرق', 'حجم الصورة أقل من 10 ميجا'],
      correct: 0,
      explain: 'الصور المولدة بالـ AI تفتقر غالباً لبيانات الكاميرا الحقيقية وتظهر نعومة مفرطة في الأنسجة.'
    },
    {
      q: 'لماذا يعتبر وسم /JavaScript أو /OpenAction داخل ملف PDF خطيراً؟',
      options: ['لأنه يغير لون الخط', 'لأنه قد ينفذ أوامر خبيثة تلقائياً بمجرد فتح الملف', 'لأنه يقلل حجم الملف'],
      correct: 1,
      explain: 'بعض ثغرات قارئات الـ PDF تُستغل عبر تشغيل سكريبتات تلقائية فور فتح المستند.'
    },
    {
      q: 'أفضل خطوة لحماية حساباتك حتى لو تسربت كلمة المرور هي:',
      options: ['استخدام نفس كلمة المرور في كل المواقع', 'تفعيل المصادقة الثنائية (2FA) عبر تطبيق تحقق', 'كتابة الباسورد في ملاحظات الهاتف'],
      correct: 1,
      explain: 'المصادقة الثنائية تمنع المخترق من الدخول حتى لو حصل على كلمة المرور.'
    }
  ];

  function renderQuiz() {
    const box = document.getElementById('quizContainer');
    if (!box) return;
    if (state.quizFinished) {
      const pct = Math.round((state.quizCorrect / QUIZ_QUESTIONS.length) * 100);
      state.immunityScore = Math.max(state.immunityScore, pct);
      safeSet(STORAGE_IMMUNITY_KEY, state.immunityScore);
      updateStatsBar();
      box.innerHTML = `
        <div style="text-align:center;padding:16px;">
          <div class="badge badge-safe" style="margin-bottom:10px;">اكتمل اختبار المناعة الرقمية</div>
          <h3>نتيجتك: ${state.quizCorrect} من ${QUIZ_QUESTIONS.length} (${pct}%)</h3>
          <p class="text-muted" style="margin:8px 0 16px;">تم تحديث مؤشر المناعة الرقمية الخاص بك في لوحة التحكم.</p>
          <button class="btn btn-primary btn-sm" id="restartQuizBtn">إعادة الاختبار</button>
        </div>
      `;
      document.getElementById('restartQuizBtn').addEventListener('click', () => {
        state.quizIndex = 0;
        state.quizCorrect = 0;
        state.quizFinished = false;
        renderQuiz();
      });
      return;
    }

    const item = QUIZ_QUESTIONS[state.quizIndex];
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;margin-bottom:10px;font-size:0.85rem;color:var(--text-secondary);">
        <span>السؤال ${state.quizIndex + 1} من ${QUIZ_QUESTIONS.length}</span>
        <span>النقاط: ${state.quizCorrect}</span>
      </div>
      <h4 style="margin-bottom:14px;">${item.q}</h4>
      <div style="display:flex;flex-direction:column;gap:8px;">
        ${item.options.map((opt, idx) => `<button class="btn btn-outline" style="justify-content:flex-start;text-align:right;white-space:normal;" data-quiz-opt="${idx}">${opt}</button>`).join('')}
      </div>
      <div id="quizFeedback" class="hidden" style="margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(6,182,212,0.1);"></div>
    `;

    box.querySelectorAll('[data-quiz-opt]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const chosen = Number(btn.dataset.quizOpt);
        const fb = document.getElementById('quizFeedback');
        const isRight = chosen === item.correct;
        if (isRight) state.quizCorrect++;
        fb.classList.remove('hidden');
        fb.innerHTML = `<strong>${isRight ? '✅ إجابة صحيحة!' : '❌ إجابة غير دقيقة:'}</strong> ${item.explain}
          <div style="margin-top:8px;"><button class="btn btn-primary btn-sm" id="nextQuizBtn">${state.quizIndex + 1 < QUIZ_QUESTIONS.length ? 'السؤال التالي' : 'عرض النتيجة'}</button></div>`;
        box.querySelectorAll('[data-quiz-opt]').forEach((b) => (b.disabled = true));
        document.getElementById('nextQuizBtn').addEventListener('click', () => {
          if (state.quizIndex + 1 < QUIZ_QUESTIONS.length) {
            state.quizIndex++;
          } else {
            state.quizFinished = true;
          }
          renderQuiz();
        });
      });
    });
  }

  /* View Switching */
  function setView(viewName) {
    state.view = viewName;
    document.getElementById('viewLanding').classList.toggle('hidden', viewName !== 'landing');
    document.getElementById('viewAuth').classList.toggle('hidden', viewName !== 'auth');
    document.getElementById('viewDashboard').classList.toggle('hidden', viewName !== 'dashboard');

    document.getElementById('dashNavLinks').classList.toggle('hidden', viewName !== 'dashboard');
    document.getElementById('userPillBox').classList.toggle('hidden', !state.user);
    document.getElementById('guestLoginBtn').classList.toggle('hidden', !!state.user || viewName === 'auth');

    if (viewName === 'dashboard') {
      setDashTab(state.dashTab);
      updateStatsBar();
      renderHistoryTable();
      renderQuiz();
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function setDashTab(tab) {
    state.dashTab = tab;
    document.querySelectorAll('[data-dash-tab]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.dashTab === tab);
    });
    ['links-files', 'media', 'lab', 'advisor', 'history'].forEach((t) => {
      const panel = document.getElementById('tab-' + t);
      if (panel) panel.classList.toggle('hidden', t !== tab);
    });
  }

  /* Chatbot Rendering (Synced between Floating Drawer and Embedded Advisor Tab) */
  function renderChatMessages() {
    const html = state.chatMessages
      .map((m) => `<div class="msg ${m.role === 'user' ? 'msg-user' : 'msg-bot'}">${escapeHtml(m.text)}</div>`)
      .join('');
    ['drawerMessages', 'embeddedMessages'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) {
        el.innerHTML = html;
        el.scrollTop = el.scrollHeight;
      }
    });
  }

  function sendChatMessage(text) {
    const clean = (text || '').trim();
    if (!clean) return;
    state.chatMessages.push({ role: 'user', text: clean });
    renderChatMessages();
    const reply = window.SecurityChatbot.generateReply(clean, { lastScan: state.lastScan });
    setTimeout(() => {
      state.chatMessages.push({ role: 'bot', text: reply });
      renderChatMessages();
    }, 180);
  }

  function exportChatTranscript() {
    const txt = state.chatMessages
      .map((m) => `[${m.role === 'user' ? 'المستخدم' : 'المستشار الأمني'}]\n${m.text}\n`)
      .join('\n---\n');
    const blob = new Blob([txt], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `CyberAI_Chat_Report_${Date.now()}.txt`;
    a.click();
    showToast('تم تصدير محادثة المستشار الأمني للتقرير');
  }

  /* Sample Preset Builders (for instant testing without needing local malware!) */
  function buildSamplePdfBuffer(mode) {
    let body = '%PDF-1.7\n1 0 obj\n<< /Type /Catalog ';
    if (mode === 'hacked') {
      body += '/OpenAction << /S /JavaScript /JS (app.alert("hack")) >> /Launch (cmd.exe) ';
    } else if (mode === 'ai') {
      body += '/Producer (ReportLab ChatGPT OpenAI GPT-4 Generator) ';
    } else {
      body += '/Producer (Microsoft Word Official Signed) ';
    }
    body += '>>\nendobj\nIn conclusion furthermore comprehensive overview\n%%EOF';
    return new TextEncoder().encode(body).buffer;
  }

  async function buildSampleImagePreset(mode) {
    const canvas = document.createElement('canvas');
    canvas.width = 240;
    canvas.height = 150;
    const ctx = canvas.getContext('2d');
    const grad = ctx.createLinearGradient(0, 0, 240, 150);
    if (mode === 'ai') {
      grad.addColorStop(0, '#7c3aed');
      grad.addColorStop(1, '#06b6d4');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, 240, 150);
    } else if (mode === 'hacked') {
      ctx.fillStyle = '#7f1d1d';
      ctx.fillRect(0, 0, 240, 150);
      ctx.fillStyle = '#fecaca';
      ctx.font = 'bold 16px sans-serif';
      ctx.fillText('Stego Payload Test', 40, 80);
    } else {
      ctx.fillStyle = '#064e3b';
      ctx.fillRect(0, 0, 240, 150);
      for (let i = 0; i < 180; i++) {
        ctx.fillStyle = `rgba(255,255,255,${Math.random() * 0.25})`;
        ctx.fillRect(Math.random() * 240, Math.random() * 150, 3, 3);
      }
    }
    const previewUrl = canvas.toDataURL('image/png');
    const extra = mode === 'ai' ? 'Midjourney C2PA AI Generated' : mode === 'hacked' ? '<script>eval("payload")<' + '/script>' : 'Canon EOS Exif Camera';
    const buf = new TextEncoder().encode('\x89PNG\r\n\x1a\n' + extra).buffer;
    return {
      name: mode === 'ai' ? 'portrait_ai_midjourney.png' : mode === 'hacked' ? 'banner_injected.png' : 'camera_photo_clean.png',
      size: buf.byteLength,
      buffer: buf,
      previewUrl,
      presetAiScore: mode === 'ai' ? 89 : mode === 'hacked' ? 22 : 11,
      presetHackScore: mode === 'hacked' ? 84 : 7
    };
  }

  /* Initialize Event Listeners */
  function init() {
    state.user = safeGet(STORAGE_USER_KEY, null);
    state.history = safeGet(STORAGE_HISTORY_KEY, []);
    state.immunityScore = safeGet(STORAGE_IMMUNITY_KEY, 60);

    if (state.user) {
      document.getElementById('userDisplayName').textContent = state.user.name;
    }

    // Navigation & CTA
    document.getElementById('brandBtn').addEventListener('click', () => setView(state.user ? 'dashboard' : 'landing'));
    document.getElementById('heroStartBtn').addEventListener('click', () => setView(state.user ? 'dashboard' : 'auth'));
    document.getElementById('heroDemoBtn').addEventListener('click', () => {
      state.user = { name: 'زائر تجريبي', email: 'demo@cyberai.local' };
      safeSet(STORAGE_USER_KEY, state.user);
      document.getElementById('userDisplayName').textContent = state.user.name;
      setView('dashboard');
      showToast('تم الدخول بالحساب التجريبي بنجاح');
    });
    document.getElementById('guestLoginBtn').addEventListener('click', () => setView('auth'));
    document.getElementById('logoutBtn').addEventListener('click', () => {
      state.user = null;
      try { localStorage.removeItem(STORAGE_USER_KEY); } catch (_) {}
      setView('landing');
      showToast('تم تسجيل الخروج');
    });

    // Auth Tabs & Form
    document.getElementById('authTabLogin').addEventListener('click', () => {
      state.authMode = 'login';
      document.getElementById('authTabLogin').classList.add('active');
      document.getElementById('authTabReg').classList.remove('active');
      document.getElementById('nameGroup').classList.add('hidden');
      document.getElementById('authSubmitBtn').textContent = 'تسجيل الدخول للمنصة';
    });
    document.getElementById('authTabReg').addEventListener('click', () => {
      state.authMode = 'register';
      document.getElementById('authTabReg').classList.add('active');
      document.getElementById('authTabLogin').classList.remove('active');
      document.getElementById('nameGroup').classList.remove('hidden');
      document.getElementById('authSubmitBtn').textContent = 'إنشاء حساب والدخول';
    });
    document.getElementById('authForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const email = document.getElementById('authEmail').value.trim();
      const pass = document.getElementById('authPass').value.trim();
      const nameInput = document.getElementById('authName').value.trim();
      if (!email || pass.length < 4) {
        showToast('يرجى إدخال البريد الإلكتروني وكلمة مرور لا تقل عن 4 أحرف');
        return;
      }
      const displayName = state.authMode === 'register' && nameInput ? nameInput : email.split('@')[0];
      state.user = { name: displayName, email };
      safeSet(STORAGE_USER_KEY, state.user);
      document.getElementById('userDisplayName').textContent = state.user.name;
      setView('dashboard');
      showToast(`أهلاً بك يا ${displayName}!`);
    });
    document.getElementById('quickDemoAuthBtn').addEventListener('click', () => {
      state.user = { name: 'حساب تجريبي', email: 'demo@cyberai.local' };
      safeSet(STORAGE_USER_KEY, state.user);
      document.getElementById('userDisplayName').textContent = state.user.name;
      setView('dashboard');
      showToast('تم تسجيل الدخول السريع بنجاح');
    });

    // Dashboard Tabs
    document.querySelectorAll('[data-dash-tab]').forEach((btn) => {
      btn.addEventListener('click', () => setDashTab(btn.dataset.dashTab));
    });

    // URL Scanner
    document.getElementById('scanUrlBtn').addEventListener('click', () => {
      const val = document.getElementById('urlInput').value.trim();
      if (!val) return showToast('أدخل رابطاً أولاً للفحص');
      const res = window.ForensicsEngine.analyzeUrl(val);
      recordScan(res, 'links-files');
      renderResultCard(res, 'linksFilesResult', false);
    });
    document.querySelectorAll('[data-url-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.getElementById('urlInput').value = btn.dataset.urlPreset;
        document.getElementById('scanUrlBtn').click();
      });
    });

    // File & PDF Scanner
    const fileInput = document.getElementById('fileInput');
    const fileDrop = document.getElementById('fileDropzone');
    fileDrop.addEventListener('click', () => fileInput.click());
    fileDrop.addEventListener('dragover', (e) => { e.preventDefault(); fileDrop.classList.add('dragover'); });
    fileDrop.addEventListener('dragleave', () => fileDrop.classList.remove('dragover'));
    fileDrop.addEventListener('drop', async (e) => {
      e.preventDefault();
      fileDrop.classList.remove('dragover');
      if (e.dataTransfer.files[0]) {
        const res = await window.ForensicsEngine.analyzeFile(e.dataTransfer.files[0]);
        recordScan(res, 'links-files');
        renderResultCard(res, 'linksFilesResult', false);
      }
    });
    fileInput.addEventListener('change', async () => {
      if (fileInput.files[0]) {
        const res = await window.ForensicsEngine.analyzeFile(fileInput.files[0]);
        recordScan(res, 'links-files');
        renderResultCard(res, 'linksFilesResult', false);
      }
    });
    document.querySelectorAll('[data-pdf-preset]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const mode = btn.dataset.pdfPreset;
        const buf = buildSamplePdfBuffer(mode);
        const name = mode === 'hacked' ? 'invoice_malicious.pdf' : mode === 'ai' ? 'research_ai_draft.pdf' : 'official_contract.pdf';
        const res = await window.ForensicsEngine.analyzeFile({ name, size: buf.byteLength, buffer: buf });
        recordScan(res, 'links-files');
        renderResultCard(res, 'linksFilesResult', false);
      });
    });

    // Image Scanner
    const imgInput = document.getElementById('imgInput');
    const imgDrop = document.getElementById('imgDropzone');
    async function handleImageObj(obj) {
      renderResultCard({ status: { badge: 'badge-cyan', label: 'جاري الفحص...' }, targetName: obj.name, hackScore: 0, aiScore: 0, summary: 'يتم تحليل البكسلات والبيانات الوصفية...', indicators: [] }, 'mediaResult', true);
      const canvasEl = document.getElementById('elaCanvas_mediaResult');
      const res = await window.ForensicsEngine.analyzeImage(obj, canvasEl);
      recordScan(res, 'media');
      renderResultCard(res, 'mediaResult', true);
      // Redraw heatmap on fresh canvas inside rendered card
      const freshCanvas = document.getElementById('elaCanvas_mediaResult');
      if (freshCanvas) {
        await window.ForensicsEngine.analyzeImage(obj, freshCanvas);
      }
    }
    imgDrop.addEventListener('click', () => imgInput.click());
    imgDrop.addEventListener('dragover', (e) => { e.preventDefault(); imgDrop.classList.add('dragover'); });
    imgDrop.addEventListener('dragleave', () => imgDrop.classList.remove('dragover'));
    imgDrop.addEventListener('drop', (e) => {
      e.preventDefault();
      imgDrop.classList.remove('dragover');
      if (e.dataTransfer.files[0]) handleImageObj(e.dataTransfer.files[0]);
    });
    imgInput.addEventListener('change', () => {
      if (imgInput.files[0]) handleImageObj(imgInput.files[0]);
    });
    document.querySelectorAll('[data-img-preset]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const preset = await buildSampleImagePreset(btn.dataset.imgPreset);
        await handleImageObj(preset);
      });
    });

    // Video Scanner
    const vidInput = document.getElementById('vidInput');
    const vidDrop = document.getElementById('vidDropzone');
    async function handleVideoObj(obj) {
      const res = await window.ForensicsEngine.analyzeVideo(obj);
      recordScan(res, 'media');
      renderResultCard(res, 'mediaResult', true);
    }
    vidDrop.addEventListener('click', () => vidInput.click());
    vidDrop.addEventListener('dragover', (e) => { e.preventDefault(); vidDrop.classList.add('dragover'); });
    vidDrop.addEventListener('dragleave', () => vidDrop.classList.remove('dragover'));
    vidDrop.addEventListener('drop', (e) => {
      e.preventDefault();
      vidDrop.classList.remove('dragover');
      if (e.dataTransfer.files[0]) handleVideoObj(e.dataTransfer.files[0]);
    });
    vidInput.addEventListener('change', () => {
      if (vidInput.files[0]) handleVideoObj(vidInput.files[0]);
    });
    document.querySelectorAll('[data-vid-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const mode = btn.dataset.vidPreset;
        const txt = mode === 'ai' ? '\x00\x00\x00\x18ftypmp42 Sora Runway Deepfake AI Video' : mode === 'hacked' ? 'MZ\x90\x00<script>powershell<' + '/script>' : '\x00\x00\x00\x18ftypmp42 Standard Camera Stream';
        const buf = new TextEncoder().encode(txt).buffer;
        handleVideoObj({
          name: mode === 'ai' ? 'ceo_statement_deepfake.mp4' : mode === 'hacked' ? 'promo_video_trojan.mp4' : 'conference_clip_clean.mp4',
          size: buf.byteLength,
          buffer: buf,
          presetAiScore: mode === 'ai' ? 86 : 14,
          presetHackScore: mode === 'hacked' ? 88 : 6
        });
      });
    });

    // Global delegated actions for Export Report & Ask Bot
    document.body.addEventListener('click', (e) => {
      const expBtn = e.target.closest('[data-action="export-report"]');
      if (expBtn) openReportModal(expBtn.dataset.scanId);

      const askBtn = e.target.closest('[data-action="ask-bot-scan"]');
      if (askBtn) {
        state.chatOpen = true;
        document.getElementById('chatDrawer').classList.remove('hidden');
        sendChatMessage('اشرح لي نتيجة آخر فحص عملته');
      }
    });

    // Modal controls
    document.getElementById('closeModalBtn').addEventListener('click', () => document.getElementById('reportModal').classList.add('hidden'));
    document.getElementById('printReportBtn').addEventListener('click', () => window.print());
    document.getElementById('downloadJsonBtn').addEventListener('click', downloadJsonReport);

    // Chatbot Drawer & Embedded Controls
    document.getElementById('chatFab').addEventListener('click', () => {
      state.chatOpen = !state.chatOpen;
      document.getElementById('chatDrawer').classList.toggle('hidden', !state.chatOpen);
    });
    document.getElementById('closeChatBtn').addEventListener('click', () => {
      state.chatOpen = false;
      document.getElementById('chatDrawer').classList.add('hidden');
    });

    document.getElementById('drawerForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const inp = document.getElementById('drawerInput');
      sendChatMessage(inp.value);
      inp.value = '';
    });
    document.getElementById('embeddedForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const inp = document.getElementById('embeddedInput');
      sendChatMessage(inp.value);
      inp.value = '';
    });

    document.querySelectorAll('[data-chat-chip]').forEach((chip) => {
      chip.addEventListener('click', () => sendChatMessage(chip.dataset.chatChip));
    });
    document.getElementById('exportChatBtn').addEventListener('click', exportChatTranscript);
    document.getElementById('clearHistoryBtn').addEventListener('click', () => {
      state.history = [];
      safeSet(STORAGE_HISTORY_KEY, []);
      updateStatsBar();
      renderHistoryTable();
      showToast('تم مسح سجل الفحوصات');
    });

    renderChatMessages();
    setView(state.user ? 'dashboard' : 'landing');
  }

  document.addEventListener('DOMContentLoaded', init);
})();
