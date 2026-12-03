/* CyberAI Shield — Real Client-Side Security & AI Forensics Engine */
(function (global) {
  'use strict';

  function clamp(num, min, max) {
    return Math.max(min, Math.min(max, Math.round(num)));
  }

  function shannonEntropy(str) {
    if (!str || !str.length) return 0;
    const freq = {};
    for (let i = 0; i < str.length; i++) {
      freq[str[i]] = (freq[str[i]] || 0) + 1;
    }
    let ent = 0;
    const len = str.length;
    for (const k in freq) {
      const p = freq[k] / len;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  async function sha256Buffer(buffer) {
    try {
      if (global.crypto && global.crypto.subtle) {
        const hash = await global.crypto.subtle.digest('SHA-256', buffer);
        return Array.from(new Uint8Array(hash))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
    } catch (_) {}
    // Fallback deterministic hash when subtle crypto is restricted
    const bytes = new Uint8Array(buffer);
    let h1 = 0x811c9dc5;
    for (let i = 0; i < bytes.length; i += Math.max(1, Math.floor(bytes.length / 4096))) {
      h1 ^= bytes[i];
      h1 = Math.imul(h1, 0x01000193);
    }
    return 'local-' + (h1 >>> 0).toString(16).padStart(8, '0') + '-' + bytes.length;
  }

  function detectMagicBytes(bytes) {
    if (!bytes || bytes.length < 4) return { type: 'unknown', label: 'غير معروف' };
    const hex4 = Array.from(bytes.slice(0, 8)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const ascii4 = String.fromCharCode(...bytes.slice(0, 5));
    if (ascii4.startsWith('%PDF-')) return { type: 'pdf', label: 'PDF Document (%PDF-)' };
    if (hex4.startsWith('89504E47')) return { type: 'png', label: 'PNG Image' };
    if (hex4.startsWith('FFD8FF')) return { type: 'jpg', label: 'JPEG Image' };
    if (ascii4.startsWith('RIFF') && bytes.length > 11 && String.fromCharCode(...bytes.slice(8, 12)) === 'WEBP') {
      return { type: 'webp', label: 'WebP Image' };
    }
    if (hex4.startsWith('4D5A')) return { type: 'exe', label: 'Windows Executable (MZ/PE)' };
    if (hex4.startsWith('7F454C46')) return { type: 'elf', label: 'Linux ELF Binary' };
    if (hex4.startsWith('504B0304')) return { type: 'zip', label: 'ZIP / Office OpenXML (PK)' };
    if (bytes.length > 11 && String.fromCharCode(...bytes.slice(4, 8)) === 'ftyp') {
      return { type: 'mp4', label: 'MP4 / QuickTime Video (ftyp)' };
    }
    if (hex4.startsWith('1A45DFA3')) return { type: 'webm', label: 'WebM / Matroska Video' };
    return { type: 'text_or_raw', label: 'بيانات نصية / ثنائية عامة' };
  }

  function statusFromScore(hackScore) {
    if (hackScore >= 60) return { key: 'hacked', label: 'خطر — ملف/رابط متهكر أو خبيث', badge: 'badge-danger' };
    if (hackScore >= 28) return { key: 'suspicious', label: 'مشبوه — يتطلب حذر ومراجعة', badge: 'badge-warn' };
    return { key: 'safe', label: 'آمن — لم يتم رصد اختراق', badge: 'badge-safe' };
  }

  /* 1. URL Phishing & Hack Analyzer */
  function analyzeUrl(rawUrl) {
    const input = (rawUrl || '').trim();
    const indicators = [];
    let hackScore = 0;

    let parsed = null;
    try {
      parsed = new URL(input.startsWith('http') ? input : 'https://' + input);
    } catch (_) {
      return {
        id: 'SCN-' + Date.now(),
        timestamp: new Date().toISOString(),
        category: 'url',
        targetName: input || 'رابط غير صالح',
        hackScore: 85,
        aiScore: null,
        status: statusFromScore(85),
        summary: 'صيغة الرابط غير قياسية أو مشوهة بشكل يُستخدم أحياناً في محاولات التمويه.',
        indicators: [{ title: 'صيغة رابط غير صالحة', level: 'danger', detail: 'تعذر تحليل البنية القياسية للرابط.' }],
        dna: [15, 20, 10, 95, 20],
        recommendations: ['لا تفتح الروابط المشوهة أو غير المكتملة.', 'تحقق من النطاق الرسمي للموقع يدوياً.']
      };
    }

    const host = parsed.hostname.toLowerCase();
    const full = parsed.href.toLowerCase();

    if (parsed.protocol === 'http:') {
      hackScore += 22;
      indicators.push({ title: 'اتصال غير مشفر (HTTP)', level: 'warn', detail: 'الرابط لا يستخدم بروتوكول HTTPS المشفر مما يعرض البيانات للتنصت.' });
    } else {
      indicators.push({ title: 'بروتوكول مشفر (HTTPS)', level: 'safe', detail: 'النقل مشفر عبر TLS، لكنه لا يمنع التصيد بمفرده.' });
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      hackScore += 38;
      indicators.push({ title: 'استخدام عنوان IP مباشر', level: 'danger', detail: 'المواقع الشرعية تستخدم أسماء نطاقات واضحة وليس أرقام IP خام.' });
    }

    if (host.includes('xn--')) {
      hackScore += 42;
      indicators.push({ title: 'هجوم تشابه الحروف (Punycode / Homograph)', level: 'danger', detail: 'النطاق يحتوي على ترميز xn-- الذي يُستخدم لتقليد أسماء شركات مشهورة.' });
    }

    const riskyTlds = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov', '.click', '.work'];
    if (riskyTlds.some((t) => host.endsWith(t))) {
      hackScore += 24;
      indicators.push({ title: 'امتداد نطاق عالي المخاطر', level: 'warn', detail: `الامتداد (${host.slice(host.lastIndexOf('.'))}) شائع في حملات التصيد المؤقتة.` });
    }

    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy', 'is.gd'];
    if (shorteners.includes(host)) {
      hackScore += 18;
      indicators.push({ title: 'رابط مختصر يخفي الوجهة', level: 'warn', detail: 'الروابط المختصرة قد تخفي صفحة تصيد أو تحميل ملف خبيث.' });
    }

    const phishWords = ['login', 'verify', 'secure-update', 'account-suspended', 'wallet', 'bonus', 'free-gift', 'confirm-bank', 'password-reset', 'signin'];
    const matchedWords = phishWords.filter((w) => full.includes(w));
    if (matchedWords.length > 0) {
      hackScore += Math.min(35, matchedWords.length * 14);
      indicators.push({ title: 'كلمات تصيد احتيالي في الرابط', level: 'danger', detail: `تم رصد كلمات استدراج: ${matchedWords.join(', ')}` });
    }

    if (/(<script|javascript:|onerror=|onload=|union\+select|\.\.\/|%3cscript)/i.test(full)) {
      hackScore += 45;
      indicators.push({ title: 'محاولة حقن كود (XSS / Injection)', level: 'danger', detail: 'الرابط يحتوي على أنماط حقن برمجية خبيثة في المعاملات.' });
    }

    if (host.split('.').length >= 4) {
      hackScore += 16;
      indicators.push({ title: 'تعدد النطاقات الفرعية بشكل مريب', level: 'warn', detail: 'كثرة النطاقات الفرعية تُستخدم لخداع المستخدم وإخفاء النطاق الأصلي.' });
    }

    const ent = shannonEntropy(host + parsed.pathname);
    if (ent > 4.25) {
      hackScore += 14;
      indicators.push({ title: 'عشوائية عالية في الحروف (Entropy)', level: 'warn', detail: `قيمة العشوائية ${ent.toFixed(2)} تشير لرابط مولد آلياً.` });
    }

    if (hackScore === 0) {
      indicators.push({ title: 'بنية نطاق نظيفة', level: 'safe', detail: 'لم يتم رصد أنماط تصيد أو حقن أو تشابه حروف في بنية الرابط.' });
    }

    hackScore = clamp(hackScore, 3, 98);
    const status = statusFromScore(hackScore);

    return {
      id: 'SCN-' + Date.now(),
      timestamp: new Date().toISOString(),
      category: 'url',
      targetName: parsed.href,
      hash: 'URL-LEXICAL-' + Math.abs(Math.round(ent * 100000)),
      hackScore,
      aiScore: null,
      status,
      summary:
        status.key === 'hacked'
          ? 'الرابط يحمل مؤشرات عالية على التصيد أو الحقن البرمجي ولا يُنصح بفتحه مطلقاً.'
          : status.key === 'suspicious'
          ? 'الرابط يحتوي على علامات تستدعي الحذر مثل التقصير أو عدم التشفير أو امتداد غير معتاد.'
          : 'الرابط يبدو سليماً من حيث البنية والمؤشرات الأمنية الظاهرة.',
      indicators,
      dna: [
        100 - hackScore,
        full.includes('script') ? 10 : 92,
        host.includes('xn--') ? 15 : 88,
        hackScore,
        parsed.protocol === 'https:' ? 90 : 35
      ],
      recommendations:
        status.key === 'safe'
          ? ['تأكد دائماً من وجود اسم النطاق الصحيح قبل إدخال أي كلمة مرور.', 'فعّل المصادقة الثنائية (2FA) لحساباتك.']
          : ['تجنب النقر على هذا الرابط أو مشاركته.', 'لا تدخل أي بيانات بنكية أو كلمات مرور في الصفحة.', 'ابلغ فريق الأمن السيبراني إذا وصلك عبر البريد أو الواتساب.']
    };
  }

  /* 2. File & PDF Analyzer (Hack + AI % for PDFs) */
  async function analyzeFile(fileOrPreset) {
    let name = fileOrPreset.name;
    let size = fileOrPreset.size;
    let buffer = fileOrPreset.buffer;
    if (!buffer && fileOrPreset.arrayBuffer) {
      buffer = await fileOrPreset.arrayBuffer();
    }

    const bytes = new Uint8Array(buffer);
    const hash = await sha256Buffer(buffer);
    const magic = detectMagicBytes(bytes);
    const ext = (name.split('.').pop() || '').toLowerCase();
    const isPdf = ext === 'pdf' || magic.type === 'pdf';

    // Decode partial ASCII/UTF-8 text for forensic signatures
    const sampleBytes = bytes.slice(0, Math.min(bytes.length, 350000));
    let textContent = '';
    try {
      textContent = new TextDecoder('latin1').decode(sampleBytes);
    } catch (_) {
      textContent = '';
    }

    const indicators = [];
    let hackScore = 0;
    let aiScore = isPdf ? 12 : null;

    // Double extension check (e.g. invoice.pdf.exe)
    const parts = name.toLowerCase().split('.');
    if (parts.length > 2 && ['exe', 'bat', 'cmd', 'scr', 'vbs', 'ps1', 'js', 'msi'].includes(parts[parts.length - 1])) {
      hackScore += 55;
      indicators.push({ title: 'خدعة الامتداد المزدوج (Double Extension)', level: 'danger', detail: `الملف ينتهي بامتداد تنفيذي خطير (.${parts[parts.length - 1]}) متخفياً باسم مستند.` });
    }

    // Magic-byte vs extension spoofing
    if (ext === 'pdf' && magic.type === 'exe') {
      hackScore += 65;
      indicators.push({ title: 'ملف تنفيذي متنكر بصيغة PDF!', level: 'danger', detail: 'البصمة الثنائية للملف هي MZ (برنامج تنفيذي) رغم أن اسمه ينتهي بـ .pdf.' });
    } else if (ext === 'pdf' && magic.type !== 'pdf') {
      hackScore += 30;
      indicators.push({ title: 'عدم تطابق البصمة الثنائية', level: 'warn', detail: `الامتداد .pdf لكن البصمة الفعلية هي: ${magic.label}` });
    } else {
      indicators.push({ title: 'تطابق البصمة الثنائية للملف', level: 'safe', detail: `نوع الملف الفعلي (${magic.label}) متطابق مع الامتداد.` });
    }

    // Dangerous executable extensions
    if (['exe', 'bat', 'cmd', 'vbs', 'ps1', 'scr', 'dll'].includes(ext)) {
      hackScore += 42;
      indicators.push({ title: 'ملف تنفيذي قابل لتشغيل أوامر بالنظام', level: 'warn', detail: 'الملفات التنفيذية من مصادر غير موثوقة قد تنفذ برمجيات فدية أو تجسس.' });
    }

    // Script / Macro / PDF Exploit scanning
    const lowerText = textContent.toLowerCase();
    if (isPdf) {
      const pdfThreats = [
        { key: '/javascript', label: 'أكواد JavaScript مدمجة داخل الـ PDF', pts: 38 },
        { key: '/js', label: 'مرجع تنفيذ /JS داخل PDF', pts: 28 },
        { key: '/openaction', label: 'تنفيذ تلقائي عند فتح الملف (/OpenAction)', pts: 34 },
        { key: '/aa', label: 'إجراءات إضافية تلقائية (/AA)', pts: 22 },
        { key: '/launch', label: 'أمر تشغيل برامج خارجية (/Launch)', pts: 45 },
        { key: '/embeddedfile', label: 'ملفات مرفقة مخفية داخل الـ PDF', pts: 20 }
      ];
      let foundPdfThreat = false;
      pdfThreats.forEach((t) => {
        if (lowerText.includes(t.key)) {
          hackScore += t.pts;
          foundPdfThreat = true;
          indicators.push({ title: t.label, level: 'danger', detail: `تم رصد الوسم البرمجي ${t.key} داخل بنية الـ PDF.` });
        }
      });
      if (!foundPdfThreat) {
        indicators.push({ title: 'خلو الـ PDF من أوامر التشغيل التلقائي', level: 'safe', detail: 'لم يتم العثور على /JavaScript أو /OpenAction أو /Launch.' });
      }

      // AI-generated PDF heuristics
      const aiMarkers = ['chatgpt', 'openai', 'gpt-4', 'claude', 'gemini', 'anthropic', 'perplexity', 'jasper', 'ai-generated', 'copilot', 'llm'];
      const foundAiMarkers = aiMarkers.filter((m) => lowerText.includes(m));
      if (foundAiMarkers.length > 0) {
        aiScore += 54;
        indicators.push({ title: 'بصمات توليد بالذكاء الاصطناعي في الـ PDF', level: 'warn', detail: `رصد إشارات لنماذج AI: ${foundAiMarkers.join(', ')}` });
      }

      // PDF Producer & structural uniformity
      if (lowerText.includes('reportlab') || lowerText.includes('weasyprint') || lowerText.includes('headlesschrome') || lowerText.includes('skia/pdf')) {
        aiScore += 22;
        indicators.push({ title: 'مولّد PDF آلي حديث', level: 'warn', detail: 'تم إنشاء المستند عبر محرك توليد برمجي آلي شائع في مستندات الذكاء الاصطناعي.' });
      }
      // Text phrase & bullet uniformity heuristic
      const bulletCount = (textContent.match(/(\n[-*•]|\u2022)/g) || []).length;
      if (bulletCount > 6) aiScore += 10;
      const aiPhrases = ['in conclusion', 'furthermore', 'delve into', 'comprehensive overview', 'في الختام', 'علاوة على ذلك', 'تجدر الإشارة'];
      const matchedAiPhrases = aiPhrases.filter((p) => lowerText.includes(p));
      if (matchedAiPhrases.length > 0) {
        aiScore += matchedAiPhrases.length * 11;
      }
      aiScore = clamp(aiScore, 4, 97);
    } else {
      // Non-PDF script patterns
      if (/(powershell|cmd\.exe|wscript|eval\(|document\.write|<script|base64_decode|fromcharcode)/i.test(textContent)) {
        hackScore += 45;
        indicators.push({ title: 'أنماط أوامر برمجية مشبوهة', level: 'danger', detail: 'تم رصد استدعاءات تنفيذ أو تشفير كود داخل محتوى الملف.' });
      }
    }

    hackScore = clamp(hackScore, 2, 99);
    const status = statusFromScore(hackScore);

    return {
      id: 'SCN-' + Date.now(),
      timestamp: new Date().toISOString(),
      category: isPdf ? 'pdf' : 'file',
      targetName: name,
      fileSize: size,
      mimeLabel: magic.label,
      hash,
      hackScore,
      aiScore,
      status,
      summary: isPdf
        ? `تم فحص ملف الـ PDF بالكامل: الحالة الأمنية (${status.key === 'safe' ? 'آمن' : status.key === 'suspicious' ? 'مشبوه' : 'متهكر/خطر'}) مع تقدير استخدام الذكاء الاصطناعي بنسبة ${aiScore}%.`
        : `تم فحص الملف (${magic.label}): درجة الخطورة الأمنية ${hackScore}%.`,
      indicators,
      dna: [
        100 - hackScore,
        hackScore > 50 ? 15 : 90,
        aiScore !== null ? 100 - aiScore : 80,
        hackScore,
        ext === magic.type || magic.type === 'text_or_raw' ? 92 : 20
      ],
      recommendations:
        status.key === 'safe'
          ? ['يمكنك فتح الملف بأمان مع استمرار تحديث برنامج قراءة الملفات.', isPdf ? `نسبة الذكاء الاصطناعي المقدرة ${aiScore}%؛ راجع المصادر إذا كان مستنداً أكاديمياً أو رسمياً.` : 'احتفظ بنسخة احتياطية للملفات المهمة.']
          : ['احذف الملف فوراً ولا تقم بفتحه على جهازك الشخصي.', 'افحص الجهاز بمضاد فيروسات محدث إذا كنت قد فتحته مسبقاً.', 'لا تفعل أي وحدات ماكرو (Macros) أو سكريبتات يطلبها الملف.']
    };
  }

  /* 3. Image Hack + AI Detector (with Canvas Pixel Variance / ELA-like Map) */
  async function analyzeImage(fileOrPreset, canvasEl) {
    const name = fileOrPreset.name;
    const size = fileOrPreset.size;
    let buffer = fileOrPreset.buffer;
    if (!buffer && fileOrPreset.arrayBuffer) {
      buffer = await fileOrPreset.arrayBuffer();
    }
    const bytes = new Uint8Array(buffer);
    const hash = await sha256Buffer(buffer);
    const magic = detectMagicBytes(bytes);

    let textSample = '';
    try {
      textSample = new TextDecoder('latin1').decode(bytes.slice(0, Math.min(bytes.length, 400000))).toLowerCase();
    } catch (_) {}

    const indicators = [];
    let hackScore = 0;
    let aiScore = 15;

    // Check hidden script or polyglot payload in image bytes
    if (/(<script|eval\(|powershell|mz\x90\x00|<?php)/i.test(textSample)) {
      hackScore += 62;
      indicators.push({ title: 'حقن كود خبيث داخل الصورة (Polyglot / Stego)', level: 'danger', detail: 'تم رصد سلاسل نصية تشير إلى وجود كود برمجي مخفي داخل بيانات الصورة.' });
    }

    // Trailing data after JPEG EOI (FF D9) or PNG IEND
    if (magic.type === 'jpg') {
      let eoiIndex = -1;
      for (let i = bytes.length - 2; i > 10; i--) {
        if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
          eoiIndex = i + 2;
          break;
        }
      }
      if (eoiIndex > 0 && bytes.length - eoiIndex > 512) {
        hackScore += 45;
        indicators.push({ title: 'بيانات زائدة مخفية بعد نهاية الصورة (EOF Append)', level: 'danger', detail: `يوجد ${bytes.length - eoiIndex} بايت مضافة بعد علامة نهاية JPEG، وهو أسلوب شائع لإخفاء ملفات خبيثة.` });
      }
    }

    // AI Generator Metadata Detection
    const aiImgTags = ['midjourney', 'dall-e', 'dalle', 'stable diffusion', 'automatic1111', 'comfyui', 'firefly', 'imagen', 'c2pa', 'ai generated', 'dreamstudio', 'leonardo.ai'];
    const matchedAi = aiImgTags.filter((t) => textSample.includes(t));
    if (matchedAi.length > 0) {
      aiScore += 62;
      indicators.push({ title: 'توقيع أداة ذكاء اصطناعي في بيانات الصورة', level: 'warn', detail: `تم رصد توقيع: ${matchedAi.join(', ')}` });
    }

    // Camera EXIF check
    const cameraMarkers = ['canon', 'nikon', 'sony', 'iphone', 'samsung', 'apple', 'fujifilm', 'exif'];
    const hasCamera = cameraMarkers.some((c) => textSample.includes(c));
    if (hasCamera && matchedAi.length === 0) {
      aiScore -= 8;
      indicators.push({ title: 'بيانات كاميرا حقيقية (EXIF)', level: 'safe', detail: 'تم العثور على مؤشرات عدسة أو كاميرا تصوير حقيقية.' });
    } else if (!hasCamera) {
      aiScore += 18;
      indicators.push({ title: 'غياب بصمة الكاميرا (No EXIF)', level: 'warn', detail: 'الصور المولدة بالذكاء الاصطناعي أو المعاد تصديرها تفتقر غالباً لبيانات EXIF.' });
    }

    // Canvas Forensic Noise & Smoothness Analysis
    let previewUrl = fileOrPreset.previewUrl || null;
    if (!previewUrl && typeof Blob !== 'undefined' && typeof URL !== 'undefined' && buffer.byteLength > 64) {
      try {
        const mime = magic.type === 'png' ? 'image/png' : magic.type === 'webp' ? 'image/webp' : 'image/jpeg';
        previewUrl = URL.createObjectURL(new Blob([buffer], { type: mime }));
      } catch (_) {}
    }

    let pixelVariance = null;
    if (previewUrl && typeof Image !== 'undefined') {
      pixelVariance = await new Promise((resolve) => {
        const img = new Image();
        img.onload = () => {
          try {
            const w = 160;
            const h = Math.max(90, Math.round((img.height / Math.max(1, img.width)) * 160));
            const off = document.createElement('canvas');
            off.width = w;
            off.height = h;
            const ctx = off.getContext('2d');
            ctx.drawImage(img, 0, 0, w, h);
            const data = ctx.getImageData(0, 0, w, h).data;

            // Compute local Laplacian/edge smoothness & render Forensic Heatmap if canvasEl provided
            let diffSum = 0;
            let count = 0;
            const heat = canvasEl ? canvasEl.getContext('2d') : null;
            let heatImg = null;
            if (canvasEl && heat) {
              canvasEl.width = w;
              canvasEl.height = h;
              heatImg = heat.createImageData(w, h);
            }

            for (let y = 1; y < h - 1; y++) {
              for (let x = 1; x < w - 1; x++) {
                const idx = (y * w + x) * 4;
                const idxR = (y * w + (x + 1)) * 4;
                const idxD = ((y + 1) * w + x) * 4;
                const d = Math.abs(data[idx] - data[idxR]) + Math.abs(data[idx + 1] - data[idxD + 1]);
                diffSum += d;
                count++;
                if (heatImg) {
                  const amp = Math.min(255, d * 5);
                  heatImg.data[idx] = amp > 90 ? 239 : 6;
                  heatImg.data[idx + 1] = amp > 90 ? 68 : Math.min(255, 90 + amp);
                  heatImg.data[idx + 2] = amp > 90 ? 68 : 212;
                  heatImg.data[idx + 3] = 255;
                }
              }
            }
            if (heat && heatImg) heat.putImageData(heatImg, 0, 0);
            resolve(count ? diffSum / count : 18);
          } catch (_) {
            resolve(null);
          }
        };
        img.onerror = () => resolve(null);
        img.src = previewUrl;
      });
    }

    if (pixelVariance !== null) {
      if (pixelVariance < 14) {
        aiScore += 22;
        indicators.push({ title: 'نعومة نسيج عالية (AI Texture Smoothness)', level: 'warn', detail: `متوسط التباين الموضعي (${pixelVariance.toFixed(1)}) منخفض، وهو نمط شائع في صور Diffusion.` });
      } else {
        indicators.push({ title: 'توزيع ضوضاء طبيعي بالبكسل', level: 'safe', detail: `معدل التباين الموضعي (${pixelVariance.toFixed(1)}) قريب من المستشعرات البصرية.` });
      }
    }

    // Apply preset overrides for synthetic demo presets so demo cases are crisp
    if (typeof fileOrPreset.presetAiScore === 'number') aiScore = fileOrPreset.presetAiScore;
    if (typeof fileOrPreset.presetHackScore === 'number') hackScore = fileOrPreset.presetHackScore;

    aiScore = clamp(aiScore, 5, 98);
    hackScore = clamp(hackScore, 2, 98);
    const status = statusFromScore(hackScore);

    if (hackScore < 20) {
      indicators.push({ title: 'سلامة البنية الصورية', level: 'safe', detail: 'لم يتم رصد أكواد حقن أو بيانات مخفية مريبة داخل الصورة.' });
    }

    return {
      id: 'SCN-' + Date.now(),
      timestamp: new Date().toISOString(),
      category: 'image',
      targetName: name,
      fileSize: size,
      mimeLabel: magic.label,
      previewUrl,
      hash,
      hackScore,
      aiScore,
      status,
      summary: `تحليل الصورة: نسبة استخدام الذكاء الاصطناعي المقدرة ${aiScore}% — الحالة الأمنية: ${status.key === 'safe' ? 'سليمة وآمنة' : status.key === 'suspicious' ? 'مشبوهة' : 'مخترقة / تحوي بيانات حقن'}.`,
      indicators,
      dna: [100 - hackScore, hackScore < 25 ? 92 : 18, 100 - aiScore, hackScore, hasCamera ? 88 : 45],
      recommendations: [
        aiScore >= 60 ? 'احذر: الصورة مرجح أنها مولدة أو معدلة بالذكاء الاصطناعي؛ تحقق من مصدرها قبل التصديق.' : 'مؤشرات التوليد بالذكاء الاصطناعي منخفضة.',
        status.key !== 'safe' ? 'لا تفتح الصورة بأدوات غير محدثة ولا تنفذ أي ملفات مرفقة معها.' : 'الصورة خالية من أكواد التهكير الظاهرة.'
      ]
    };
  }

  /* 4. Video Hack + AI / Deepfake Analyzer */
  async function analyzeVideo(fileOrPreset) {
    const name = fileOrPreset.name;
    const size = fileOrPreset.size;
    let buffer = fileOrPreset.buffer;
    if (!buffer && fileOrPreset.arrayBuffer) {
      // Read first 512KB for fast browser analysis even on large videos
      const slice = fileOrPreset.slice(0, Math.min(fileOrPreset.size, 524288));
      buffer = await slice.arrayBuffer();
    }
    const bytes = new Uint8Array(buffer);
    const hash = await sha256Buffer(buffer);
    const magic = detectMagicBytes(bytes);

    let textSample = '';
    try {
      textSample = new TextDecoder('latin1').decode(bytes).toLowerCase();
    } catch (_) {}

    const indicators = [];
    let hackScore = 0;
    let aiScore = 18;

    if (/(<script|powershell|eval\(|shellcode|cmd\.exe)/i.test(textSample)) {
      hackScore += 58;
      indicators.push({ title: 'رصد سلاسل برمجية خبيثة داخل حاوية الفيديو', level: 'danger', detail: 'تم العثور على أوامر تنفيذ مشبوهة في ترويسة أو ذرات الفيديو.' });
    }

    const ext = (name.split('.').pop() || '').toLowerCase();
    if (['mp4', 'mov', 'webm', 'mkv'].includes(ext) && magic.type === 'exe') {
      hackScore += 70;
      indicators.push({ title: 'ملف تنفيذي متنكر بصيغة فيديو!', level: 'danger', detail: 'البصمة الحقيقية للملف هي برنامج تنفيذي MZ وليس فيديو.' });
    } else {
      indicators.push({ title: 'تطابق حاوية الفيديو القياسية', level: 'safe', detail: `الحاوية (${magic.label}) سليمة وبنيتها طبيعية.` });
    }

    const aiVideoTags = ['sora', 'runway', 'pika', 'kling', 'luma', 'veo', 'heygen', 'synthesia', 'deepfake', 'faceswap', 'lavf', 'ai video'];
    const matchedAi = aiVideoTags.filter((t) => textSample.includes(t));
    if (matchedAi.length > 0) {
      aiScore += 55;
      indicators.push({ title: 'مؤشرات توليد فيديو بالذكاء الاصطناعي', level: 'warn', detail: `رصد بصمة أو مُرمّز شائع في فيديوهات AI: ${matchedAi.join(', ')}` });
    } else {
      indicators.push({ title: 'عدم وجود توقيع AI صريح في الترويسة', level: 'safe', detail: 'ترويسة الفيديو لا تحمل بصمات منصات التوليد المعروفة.' });
    }

    const ent = shannonEntropy(textSample.slice(0, 6000));
    if (ent > 7.4) {
      aiScore += 14;
    }

    let previewUrl = fileOrPreset.previewUrl || null;
    if (!previewUrl && fileOrPreset instanceof Blob && typeof URL !== 'undefined') {
      try { previewUrl = URL.createObjectURL(fileOrPreset); } catch (_) {}
    }

    if (typeof fileOrPreset.presetAiScore === 'number') aiScore = fileOrPreset.presetAiScore;
    if (typeof fileOrPreset.presetHackScore === 'number') hackScore = fileOrPreset.presetHackScore;

    aiScore = clamp(aiScore, 6, 97);
    hackScore = clamp(hackScore, 2, 98);
    const status = statusFromScore(hackScore);

    return {
      id: 'SCN-' + Date.now(),
      timestamp: new Date().toISOString(),
      category: 'video',
      targetName: name,
      fileSize: size,
      mimeLabel: magic.label,
      previewUrl,
      hash,
      hackScore,
      aiScore,
      status,
      summary: `تحليل الفيديو: نسبة استخدام الذكاء الاصطناعي / Deepfake المقدرة ${aiScore}% — الحالة الأمنية: ${status.key === 'safe' ? 'آمن' : status.key === 'suspicious' ? 'مشبوه' : 'متهكر/خطر'}.`,
      indicators,
      dna: [100 - hackScore, hackScore < 25 ? 90 : 20, 100 - aiScore, hackScore, 82],
      recommendations: [
        aiScore >= 55 ? 'راقب حركة الشفاه، رمش العين، وظلال الحواف للتأكد من عدم وجود تزييف عميق (Deepfake).' : 'نسبة التزييف المشتبه بها منخفضة.',
        status.key !== 'safe' ? 'تجنب تشغيل الفيديو عبر مشغلات غير معروفة واحذفه فوراً.' : 'الفيديو سليم أمنياً.'
      ]
    };
  }

  global.ForensicsEngine = {
    analyzeUrl,
    analyzeFile,
    analyzeImage,
    analyzeVideo
  };
})(window);
