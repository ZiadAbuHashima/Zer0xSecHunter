# مراجعة الجودة (QA) — v1.3

الملف ده بيقول بالظبط إيه اللي اتجرب، وإيه اللي كان مكسور، وإيه اللي اتصلح، والأرقام الحقيقية.
كل رقم هنا **مقاس** على الجهاز، مش محسوب على الورق. وكل حاجة ما اتقاستش مكتوب جنبها إنها ما اتقاستش.

## ١. إيه اللي اتجرب وكام حالة

| الحاجة | الحالات | الملف |
| --- | --- | --- |
| اختبارات الوحدة والتكامل | **667** اختبار، كلهم بيعدّوا | `tests/` |
| اختبارات الميزات (كل أمر CLI، كل نوع قرار AI، كل مرحلة) | **51** فحص، كلهم بيعدّوا | سكربت خارجي `/tmp/feature_test.py` (مش جزء من المستودع) |
| سقوف (caps) — كل سقف بيتأكد إنه بيوقف الشغل فعلًا | 58 | `tests/test_caps.py` |
| مسارات الفشل (أداة ناقصة، كونفيج غلط، مفتاح غلط، هوست مش بيرد، تايم أوت، خارج النطاق، صفحة تحدي، checkpoint مرفوض) | 18 | `tests/test_failure_paths.py` |
| الأوامر والـflags بتاعة الـCLI | 25 | `tests/test_cli.py` |
| قياس التوكنز | 11 | `tests/test_tokens.py` |
| كفاءة التوكنز (موديلات، دمج، كاش، enum، سجل الاستخدام) | 24 | `tests/test_token_efficiency.py` |
| المحادثة الواحدة (تأجيل، نداء واحد، تقسيم من غير حذف) | 11 | `tests/test_single_shot.py` |
| مطابقة الاستشارات الحتمية + searchsploit (من غير موديل) | 15 | `tests/test_advisory_leads.py` |
| تغييرات مراجعة senior (v1.4): الشرح الاختياري، لا تخمين إصدارات، Wayback/robots/headers، ترتيب الخطورة، المصادقة | 31 | `tests/test_senior_review.py` |
| تبسيط أمر run (v1.5): اتشالت أعلام التفويض، `-d`/`-s` بدل `--apex`/`--scope-only` | 639 ← 641 (+2) | `tests/test_cli.py` |
| واجهة الترمينال والسرعة (v1.6): بانر، ألوان، تقدم حي، checkpoint بثلاث اختيارات، اكتشاف ثنائيات بأسماء بديلة، liveness متوازية | 641 ← 667 (+26) | `tests/test_console_ux.py` |

كل أمر في الـCLI اتجرب كعملية حقيقية (`python -m zer0x ...`) مع كود الخروج والمخرجات:
`export`, `summary`, `scan-js`, `crawl-plan`, `config-check`, `run`, `self-test`, `report`, `config-init`.
كل flag اتأكد إنه بيعمل حاجة، مش بس موجود في `--help`.

## ٢. اللي كان مكسور واتصلح

1. **حساب التوكنز كان بيعدّ حروف مش توكنز.** الكود كان بيحسب `len(str(packet))` ويسميه "توكنز".
   ده طول repr لـdict، يعني حروف. اتصلح: بقى في `zer0x/tokens.py` بيعدّ التوكنز الحقيقية
   (tiktoken `cl100k_base` لو متسطّبة، وإلا `ceil(chars/4)` ومكتوب في التقرير إنها تقديرية).
   والفاتورة بقت على الـprompt اللي بيتبعت فعلًا، مش على الـpacket.
2. **تمانية إعدادات كانت متعرّفة ومحدش بيقراها.** `global_concurrency`, `user_agents`,
   `respect_retry_after`, `headless_attempts_per_host`, `headless_timeout_s`, `api_probe_methods`,
   `max_api_hosts`, و`max_js_per_host` (النسخة المكرّرة في `Budgets`).
   التقرير كان بيطبعها كأن التشغيلة بتحترمها. كل واحدة منهم اتوصلت بمسارها وبقى ليها اختبار.
3. **نداءات `tool_remedy` مكانتش بتتحسب على ميزانية الـAI خالص** — يعني كان ممكن الـ60 نداء يتعدّوا
   من غير ما حد ياخد باله. اتصلح: بتتحسب قبل ما تتبعت، وليها سقف 10.
4. **الـCLI كان بيرمي traceback** على checkpoint مرفوض، أو تاريخ غلط، أو `run.db` مش موجود.
   بقى بيطبع سطر واحد وكود خروج مميز (3 = وقف عند checkpoint، 1 = حاجة محتاجة تتصلح، 2 = أمر غلط).
5. **التقرير كان بيتبني قبل تسجيل استهلاك الموديل**، فكان بيطبع صفر. التسجيل بقى جوه مرحلة التقرير.
6. **`Path` كان متعرّف جوه دالة** في `__main__.py` فكان بيكسر أمر `run` بـ`UnboundLocalError`.
7. **`max_js_per_host` كان متعرّف مرتين** بقيمتين ممكن يختلفوا. فضل واحد بس، في `ScanProfile`.

## ٣. التوكنز — مقاسة مش مقدّرة

العداد: **tiktoken / cl100k_base**. ده tokenizer حقيقي، بس مش بتاع جوجل بالظبط (جوجل مش بتنشر
التوكنزر بتاعها)، فالأرقام قريبة ومش مطابقة للفاتورة الرسمية.

| الحالة | النداءات | التوكنز | السقف |
| --- | --- | --- | --- |
| التشغيلة الكاملة على الـfixture (عادي) | 3 | **4,362** | 400,000 |
| التشغيلة الكاملة على الـfixture (محادثة واحدة) | 1 | **2,996** | 400,000 |
| أسوأ حالة مخططة بالحصص (44 نداء، أكبر packet مسموح) | 44 مخططة / **3 مبعوتة** | **46,265** | 400,000 |

يعني أسوأ حالة = **11.6%** من سقف التوكنز، و**44 من 60** نداء مخططة،
و**3 نداءات مبعوتة فعلًا** بعد دمج النداءات وتقسيمها بالحجم (2 من غير
الشرح الاختياري). الفرق بين المخطط والمبعوت هو الدمج: الحصص بتحدد
عدد القرارات، والدمج بيحدد عدد النداءات. الحساب القديم (حروف مكان
توكنز) كان هيحصّل **102,790** — أكتر من ضعف الرقم الحقيقي.

تفصيل التشغيلة الحقيقية (أعيد قياسها 2026-12-10 بعد مراجعة senior،
`qa/tokens_measured.py`): host_kind+deep_crawl مدمجين 1 نداء / 643 توكن ·
secret_triage+result_reality مدمجين 1 / 1,586 · explain 1 / 2,133
(12 عنصر — الشرح على `gemini-3.8-flash`، الباقي على
`gemini-3.5-flash-lite`). مفيش نداء `advisory_lead` أصلًا: الموديل
مبقاش بيقترح استشارات. في وضع المحادثة الواحدة: نداء واحد /
2,996 توكن لـ 15 عنصر، والقواعد الحتمية حسمت عنصرين قبل الموديل
(`secret_triage: 1`، `deep_crawl: 1`). الأرقام القديمة (4 نداءات /
4,155 توكن، أسوأ حالة 54 / 59,179) كانت قبل ما القرارات التلاتة
المتقاعدة تتشال؛ الأرقام الجديدة هي المقاسة دلوقتي. ملاحظة: الـ
self-test بيشغّل `--explain` صراحة عشان مسار الشرح يتجرب end-to-end،
فالتشغيلة العادية الافتراضية (من غير `--explain`) بتبقى نداءين /
2,229 توكن بس.

**ملاحظة على العدّ:** العداد `tiktoken cl100k_base` وكيل عن توكنايزر
Gemini، مش هو نفسه — الأرقام قريبة من فاتورة جوجل ومش مطابقة ليها.
`doctor` وفحص ما قبل التشغيل بيقيسوا `countTokens` بتاع جوجل مرة
واحدة على نص الفحص وبيقارنوه بالعداد المحلي.

## ٤. الأداء — مقاس على الجهاز

| العملية | الرقم |
| --- | --- |
| `ScopeGate.check` | 4.69 ميكروثانية |
| `normalize_path` | 4.14 ميكروثانية |
| `endpoint_key` | 4.17 ميكروثانية |
| تحول SQLite واحد | 46.5 ميكروثانية |
| إعادة كتابة JSON لـ200 هوست | 1,116 ميكروثانية |
| تشغيلة كاملة على الـfixture | **11.86 ثانية** (3 نداءات موديل، 4,362 توكن) |

- 60 ألف URL × 12.5 ميكروثانية = **0.75 ثانية** (الرقم القديم كان 0.6 على أساس 10 ميكروثانية).
- 60 ألف تحول SQLite = **2.79 ثانية** (القديم 2.3).
- 60 ألف إعادة كتابة JSON = **67 ثانية** (القديم 43).

**نموذج الوقت**: الجدول اللي فيه سيناريوهات 200 هوست **حساب مش قياس**. القاعدة اللي بيقوم عليها
(الزمن ≈ عدد الطلبات ÷ الـrps) اتأكدت بقياس: 100 طلب عند 50 rps = 1.99 ثانية، و200 طلب عند 200 rps
= 1.01 ثانية. الزمن الثابت (subfinder + httpx + portscan + wayback = 350 ثانية) لسه تقدير.

**التزامن**: البوابة بتنزل فعلًا. بحد 4 و16 خيط: أعلى عدد طلبات متزامنة = 4 و16 بالظبط، و12 خيط
استنوا. ملاحظة غريبة سجلناها: بحد 16 الطلبات خلصت في 1.24 ثانية، وبحد 4 في 0.027 ثانية — السبب
غالبًا الـlisten backlog بتاع سيرفر الاختبار (5) مش البوابة.

## ٥. اختبار تفاضلي — الأدوات الحقيقية ضد المسار المدمج

نزّلنا الأدوات الرسمية (linux_amd64 من GitHub releases) وشغلناها على **نفس السيرفر المحلي**
اللي المسار المدمج زاره، في نفس اللحظة:

| الأداة | النتيجة | المقارنة |
| --- | --- | --- |
| **httpx 1.13.1** | 200 · "Zer0x Fixture App" · tech: `Python:3.10.12`, `jQuery:3.4.1` | الحالة والعنوان متطابقين. التقنيات مختلفة: المدمج شاف `FixtureCMS 2.1` من الـmeta، httpx شاف jQuery من اسم الملف وPython من الهيدر. **كل واحد شاف حاجة التاني ماشفهاش** |
| **katana 1.9.0** | 7 روابط، منهم 2 JS | المدمج كان عنده نفس الـ7 + `/login` + مسارات API المستخرجة من الـbundle. يعني المدمج مش أقل هنا |
| **naabu 2.8.0** | بورتات 8080 و بورت الـfixture | **مطابق تمامًا** لسكان TCP المدمج |
| **dnsx 1.3.1** | مفيش مخرجات لـ`localhost` | متوقع: dnsx بيسأل DNS بس، والمدمج بيستخدم resolver النظام (بيقرا `/etc/hosts`) |
| **subfinder 2.17.0** | اشتغل، النسخة اتقرت | **ما اتقارنش**: بيعتمد على مصادر passive خارجية، ومفيش fixture بيرد عليها، والسؤال عن دومين مش بتاعنا مش مسموح |

## ٦. اللي ما اتقدرناش نختبره هنا (بصراحة)

- **هدف حقيقي على النت**: ممنوع بالتصميم. الـfixture المحلي هو أقصى حاجة اتجربت.
- **Gemini الحقيقي**: مفيش مفتاح هنا. الـstub بيحاكي شكل الـREST بالظبط، بس مش بيتأكد من
  سلوك الموديل الحقيقي ولا من فاتورة جوجل.
- **SecLists وKiterunner**: مش موجودين على الجهاز، فـ`config-check` بيقول MISSING (وده الصح).
- **nmap**: مش موجود، فمسار الـnmap المدمج هو اللي اشتغل.
- **Windows**: مفيش.
- **تشغيلة بـ200 هوست و60 ألف URL**: مفيش بنية تحتية ليها هنا؛ الأرقام فوق كلها من قياسات صغيرة
  وحساب واضح، والفرق بينهم مكتوب.

## ٧. إزاي تعيد كل ده بنفسك

```bash
python -m pytest -q                      # 641 اختبار
python bench/bench.py                    # تكلفة كل عملية
python qa/tokens_measured.py /tmp/t      # التوكنز: تشغيلة حقيقية + أسوأ حالة
python qa/perf_measured.py /tmp/p        # الأداء + التحقق من نموذج الوقت
python qa/diff_tools.py /tmp/d           # الأدوات الحقيقية ضد المدمج (محتاج /tmp/pd/bin)
```

## ٨. جولة التصليب (2026-12-10) — إيه اللي اتصلح

1. **`requirements.txt` كان ناقص `PyYAML` و`tiktoken`.** من غير PyYAML
   كل الأوامر بتفشل عند الاستيراد، ومن غير tiktoken العدّ بيقع على تقدير
   `chars/4`. الاتنين بقوا في المتطلبات، ومعاهم `.gitignore` (بيمنع
   `config.yaml` و`run.db` و`ai-cache.json`) و`config.yaml.example`.
2. **الخصم من الميزانية كان بالحروف في مسار.** `AiQueue.ask` كان بيخصم
   `packet["bytes"]` (حروف) كأنها توكنات. بقى بيخصم توكنات معدودة على
   الباكيت، و`price_request` موثّق إنه بيعدّ البرومبت الفعلي اللي
   `GeminiClient` بيبعته.
3. **كاش قرارات دائم** (`zer0x/aicache.py`): نفس السؤال عن نفس الدليل
   بيتجاوب مرة واحدة، عبر التشغيلات. اختبار بيثبت إن تشغيلة تانية بنفس
   الأسئلة بتعمل 0 نداءات موديل.
4. **سقف إخراج لكل نوع قرار** بدل القايمة الفاضية: 200 للتصنيف، 400
   للتجميع والاستنتاج، 800 لاقتراحات الاستشارات، 1200 للشرح — اتغيرت
   في جولة كفاءة التوكنز لـ 256 للتصنيف و512 للشرح والاستشارات (قسم ٩).
5. **إجابة بايظة كانت بتضيع في صمت.** `_parse_answers` بقت بترجّع
   `(answers, ok)`، و`run_decisions` بيسجّل العناصر دي `skipped` بالسبب
   بدل ما يطبّق `{}`. و`reask` كان **بيمسح** سجل العناصر المتخطاة حتى
   لو الإجابة فاضية — اتصلح: السجل بيفضل لحد ما تتجاوب فعلًا.
6. **قرارات الموديل كانت بتضيع من `run.db`.** سر الموديل رقّاه في مرحلة
   الـ correlate كان بيظهر في تقرير الذاكرة ومش موجود في قاعدة البيانات،
   فإعادة بناء التقرير من `run.db` كانت بتفقده. `run_decisions` بقى
   بيحفظ الحالة بعد كل دفعة، و`run_pipeline` بيحفظ مرة أخيرة في الآخر.
   فيه اختبار انحدار بيثبت إن السر المُرقّى موجود بعد إعادة التحميل.
7. **أوامر القراءة كانت بتخلق قاعدة فاضية.** `summary`/`report`/`export`
   على مسار مش موجود كانت بتعمل ملف `run.db` فاضي وبعدين تفشل. `StateStore`
   بقى فيه وضع قراءة فقط بيرفض الملف المش موجود من غير ما يخلقه.
8. **الأسرار بقت مخفية افتراضيًا** في التقرير والـ export والـ `scan-js`،
   مع opt-in صريح `--include-secret-values` / `--show-values`.
9. **الـ probes معلنة ومحدودة.** `doctor` كان بيعمل نداءين (فحص + حدود)
   من غير ما يقول؛ بقى نداء واحد لما الموديل بيرد، وبيطبع العدد. و
   `recommend_model` كان بيجرّب لحد 5 موديلات، بقى 2 كحد أقصى.
10. **`doctor` كان مكسور على `config.json`.** كان بيستورد `load_config`
    اللي مش موجودة أصلًا في `zer0x/config.py`، فكان بيقول BROKEN على ملف
    سليم. بقى بيستخدم `ToolConfig.load`، ومعاه تلميحات تثبيت للأدوات
    الناقصة.
11. **`error_journal.py` بقى أمر CLI** (`zer0x error-journal`) بعد ما
    اتنقل لداخل حزمة `zer0x/`.
12. **أخطاء صغيرة:** `return` مش واصل في `_generate`، وتظليل متغير في
    `OfflineAiClient` — الاتنين اتصلحوا.

**محدودية معروفة ومتسجلة، مش متصلحة:** إعادة كتابة الحالة كاملة في
`store.save()` بتكلف O(حجم الحالة) بعد كل دفعة قرارات — مقاسة 1.9ms
لـ 200 هوست (`bench/bench.py`)، ومقبولة قدام فقدان القرارات. إعادة كتابة
JSON لـ 60 ألف URL لسه بتاخد ~67 ثانية (من `QA.md` القديم) ومتقاستش
من جديد لأنها مش في مسار التشغيل العادي.

## ٩. جولة كفاءة التوكنز والمحادثة الواحدة (2026-12-10) — إيه اللي اتغيّر

1. **الموديل اتنقل.** `gemini-2.0-flash` كان هو الافتراضي، واتقفل من
   جوجل في ١ يونيو ٢٠٢٦. الافتراضي دلوقتي `gemini-3.5-flash-lite`
   للتصنيف والاستخراج، و`gemini-3.8-flash` للشرح بس
   (`ai.MODEL_CLASSIFY` / `ai.MODEL_SYNTHESIS` — ثابت واحد لكل موديل،
   و`synthesis_model:` اختياري في `config.yaml`). الموديل اللي ردّ
   فعلًا بيتسجّل في كل نداء. `doctor` بيحذّر لو الموديل المتظبط
   متقفل، والـ 404 بيقول تستخدم إيه بداله. أرقام RPM/RPD للـ free tier
   **مش** مكتوبة في الكود: بتختلف من مشروع للتاني، وبتتشاف في AI Studio.
2. **نداء واحد لكل مرحلة، مش نداء لكل قرار.** `run_decisions` كان
   بيدمج وبس؛ دلوقتي بيدمج **وبيقسّم بالحجم الحقيقي**
   (`zer0x/batching.py`): البرومبت المدمج سقفه 30,000 حرف / 8,000
   توكن / 20 عنصر، والتقسيم بيتسجّل مش بيتخبّى. وضع المحادثة الواحدة
   بيستخدم نفس المقسّم (مع دمج عبر المراحل، لأنه آخر التشغيلة)، مش
   نظام تاني منافس. أسوأ حالة مبعوتة: 21 نداء (20 محادثة واحدة)
   بدل 44 مخططة.
3. **إجابة فاشلة بتتعاد مرة وبعدين بتتقسّم.** نداء رجّع JSON مش صالح
   أو إجابة اتقطعت عند سقف الإخراج بيتعاد مرة واحدة بنفس الدفعة،
   وبعدين بيتقسّم نصين وكل نص بيتسأل لوحده لحد عنصر واحد. العنصر
   اللي لسه ملوش إجابة بيتسجّل `skipped` بالسبب، مش بيتحذف.
4. **القواعد الحتمية قبل الموديل، وبالعدد.** `plan` بقى بيحسب
   `skipped_deterministic` لكل نوع قرار (هوست نوعه متسجّل، سر
   القاعدة أكدته، مرشح مكرر أو موجود أصلًا) وبيسجّله في
   `state.ai_deterministic_skipped` وفي التقرير. `ScanProfile.ai_single_shot`
   كان متعرّف ومحدش بيقراه — اختبار السقوف مسكه — وبقى هو مصدر
   الحقيقة مع فلاج الـ RunConfig.
5. **الكاش بقى بمفتاح الموديل + نسخة المخطط.** نفس السؤال بنفس
   الدليل على موديل مختلف بيتسأل من جديد؛ إجابة Flash-Lite مش
   بتتستخدم مكان إجابة Flash. وبيتخزّن بس الإجابات اللي اتطبقت
   فعلًا (إجابة مرفوضة مش قرار يستاهل يتخزّن).
6. **إدخال أصغر وإخراج أصغر.** الباكيت 3,000 حرف بدل 4,000، والسطر
   200 بدل 300. سقف الإخراج 256 للتصنيف و512 للشرح والاستشارات
   (كان 200/1200/800). نداء تصنيف من عنصر واحد بيستخدم
   `text/x.enum`؛ `host_kind` مستثنى عمدًا لأن إجابته محتاجة حقل
   `kind` والـ enum معندوش مكان يحطه. مستوى التفكير `minimal`
   للتصنيف و`low` للشرح على موديلات Gemini 3.x.
7. **سجل استخدام لكل نداء.** سطر الـ usage وسطر `model-calls.jsonl`
   بقى فيهم الموديل اللي ردّ فعلًا، `cached_tokens`،
   `thoughts_tokens`، والزمن بالمللي ثانية. `countTokens` بتاع جوجل
   بيتقاس مرة واحدة في فحص ما قبل التشغيل وفي `doctor` وبيتقارن
   بالعداد المحلي.
8. **أخطاء اتلقت واتصلحت في الجولة دي:**
   - `_prompt_for` كان بيقطع الـ JSON بتاع الـ items عند 20,000 حرف
     والمقسّم بيسمح ببرومبت 30,000 — النداء الكبير كان بيوصل
     للموديل JSON مكسور والنداء كله بيضيع. بقى 28,000.
   - `ACTIONS_BY_KIND` و`FIELDS_BY_KIND` مكانش فيهم `advisory_lead`
     أصلًا، فالبرومبت كان بيقول للموديل "الأفعال المسموحة:" فاضية.
   - `chunk_requests` كان بيدمج عبر حدود المراحل في مسار المراحل —
     قرارات مرحلة بتتسأل مع قرارات مرحلة تانية في نفس النداء.
     التقسيم دلوقتي بيحترم حدود المراحل إلا في المحادثة الواحدة.
   - اختبارات المحادثة الواحدة كانت مكتوبة ومش متشغّلة أبدًا؛ لما
     اتشغّلت طلع فيها 3 أخطاء (مفتاح اختبار `"x" * 32` بيترفض
     لأنه فيه `xxx`، و`monkeypatch` في fixture على مستوى الموديول،
     ومساعد بيبني evidence بيتكسر في الـ redact).
9. **Gemini Decisions API: ما اتعملش.** الأولويات ١–٧ كلها خضرا،
   بس القرار API لسه تجريبي وجودته على triage أمني مش مثبتة،
   والتحقق منه محتاج مفتاح Gemini حقيقي ومقارنة اتفاق على أهداف
   حقيقية — مفيش حاجة من دول متاحة هنا. الـ pilot متسجّل كشغل
   مستقبلي، مش كحاجة اتعملت نصها: مرحلة واحدة، أسئلة مقفولة،
   fallback على Flash-Lite، وفحص اتفاق قبل أي توسّع.

## ١٠. جولة حد الـ AI والاستئناف (2026-12-10) — التشغيلة بتكمل حتى لو الحصة خلصت

1. **الـ 429 بقى حالة لوحدها، مش "model error".** `ai.is_limit_error`
   بيميز 429 / `RESOURCE_EXHAUSTED` / quota عن أي فشل تاني. أول 429 في
   `decide.run_requests` بيلزق التشغيلة على العميل الـ offline (`_latch_offline`:
   `ctx.ai` و`ctx.executor.ai` بيتبدلوا)، وكل طلب لسه في الطابور بيتسجل
   معلق بنفس السبب من غير ما يتبعت — إرساله كان هيخبط في نفس الحد.
   النداء اللي ضرب الحد اتعمله retry مرتين أصلًا في `_post_json`، فمفيش
   محاولة تالتة جوه التشغيلة.
2. **الـ preflight اللي بيرجع 429 مش بيقتل التشغيلة.** `run_pipeline` كان
   بيرمي `ApiKeyError` على أي preflight فاشل، فتشغيلة تبدأ والحصة
   مخلصة كانت بتموت بـ traceback قبل ما تلمس الهدف. دلوقتي الـ 429
   بيحوّل التشغيلة لـ offline وبيسجل السبب؛ الـ 404 والمفتاح الغلط
   لسه بيرفضوا التشغيلة.
3. **اللي ما اتجاوبش بيتسجل، مش بيضيع.** عنصر العميل الـ offline ما
   يقدرش يجاوبه (`{}` — زي الشرح `explain`) كان بيختفي من غير سجل، فـ
   `reask` مكانش يقدر يسأله أبدًا. دلوقتي بيتسجل معلق: `ai_limit_exhausted`
   لو الحد هو السبب، و`no model in this run (offline)` لو التشغيلة من
   غير موديل أصلًا. إجابة `{}` من موديل حي لسه رفض مش تعليق.
4. **`reask` اتبنى من جديد على نفس مسار المراحل.** كان بيدعي
   `ai.decide` بنفسه: من غير كاش، من غير تقسيم، ومن غير ما يعيد
   المطابقة الاستشارية — فقرار اتعاد ماكانش بيوصل للنتائج. دلوقتي
   بيستخدم `run_requests` (نفس الكاش والتقسيم والـ retry والـ latch)،
   وبيزرع الـ budget باللي اتصرف أصلًا فالـ cap مش بيتصرف مرتين،
   وبعد التطبيق بيعيد المطابقة الاستشارية وبناء النتائج وإعادة
   التقييم (نفس المتابعة الحتمية بتاعة المحادثة الواحدة). `zer0x resume`
   هو نفس الأمر باسم أوضح.
5. **التقرير والـ CLI بيقولوا إيه المعلق.** `coverage.ai_limit_pending`
   في الـ JSON، وقسم في رأس التقرير وفي قسم التغطية بعدد القرارات
   المعلقة ونوعها وأمر الاستئناف. الـ CLI بعد التشغيلة بيطبع العدد
   والأمر من غير traceback.
6. **مقاس على الـ fixture (بعد الجولة):** الافتراضي 4 نداءات / 4,745
   توكن، المحادثة الواحدة 1 نداء / 3,178 توكن، النتائج 11، الأسرار 8 —
   نفس أرقام جولة الـ workflow (التوكنز زادت عن 4,155 بتاعة جولة
   الكفاءة لأن الـ fixture بقى فيه نتائج وأسرار أكتر بعد شغل الـ
   no-drop، فالـ explain pass أكبر؛ عدد النداءات زي ما هو).

## ١١. جولة مراجعة senior (2026-12-10) — خمس نقاط ضعف وخمس مزايا

### اللي اتشال (واختباره في `tests/test_senior_review.py`)

1. **EXPLAIN opt-in بس** (`--explain`): `plan` من غيره مبيطلعش أي
   طلب شرح، حتى لو فيه findings من غير شرح؛ والـ estimate بيحسبه صفر
   من غير الفلاج. الـ self-test بيشغّله صراحة.
2. **لا AI في الـ CVE**: `ADVISORY_LEAD` و`VERSION_INFERENCE` و
   `CORRELATE` اتشالوا من `QUOTAS` و`PRIORITY` و`ALLOWED` (مجموعة
   الأفعال بتاعتهم فاضية) و`apply_answer` بيرفض أي إجابة ليهم، حتى
   لو جاية من كاش قديم. الـ CVE بييجي من الجدول / `--feed` /
   `searchsploit --json` بس، والاختبارات بتثبت إن عنوان من غير CVE
   مبيتألفلوش CVE (بيبقى lead برقم EDB)، وإن المطابقة بترفض المكوّن
   أو الإصدار الغلط.
3. **لا تخمين إصدارات**: الإصدار المجهول بيفضل `version_candidates`
   و`host.versions` مفيهاش أي `AI_INFERRED` بعد الـ correlate.
4. **تجميع حتمي بس**: هوستين على نفس الـ IP + البانر + التقنيات
   بيتجمعوا، وهوست واحد مبيتجمعش — من غير أي نداء موديل.
5. **katana دايمًا JS-aware**: `-jsl -jc` حتى مع `js_crawl=False`؛
   والـ headless واحدة لكل هوست و5 في التشغيلة (6 هوستات متحدية →
   5 محاولات بس، والسادس مرفوض بالميزانية).

### اللي اتضاف (واختباره)

6. **Wayback**: `parse_cdx` / `parse_tool_url_list` + تشغيلة كراول
   كاملة بتثبت إن روابط robots/sitemap/wayback بتدخل `state.pages`
   بالمصدر الصح، وإن مسار API تاريخي بيوصل لـ `api_bases_from_urls`.
   في تشغيلة الـ fixture الحقيقية: 6 روابط pre-crawl من
   robots/sitemap، والـ CDX اترفض من الـ scope gate واتسجل
   (`wayback unavailable (ScopeRefusal)`) — زي `crt.sh` بالظبط.
7. **robots/sitemap**: بارسرز حتمية + الـ fixture بقى فيه
   `sitemap.xml`.
8. **Security headers**: 6 هيدرز ناقصة + فلاج كوكيز، بلا AI؛
   تشغيلة الـ fixture بتطلع finding `missing_security_header`
   (السيرفر مبيبعتش أي هيدر من الستة).
9. **ترتيب الخطورة**: `risk_order` بيحط الهوست اللي عليه بورت غير
   قياسي + CVE مرشح قبل الهوست الهادي؛ و`plan_run(order=...)`
   بيمشي على الترتيب ده.
10. **المصادقة**: `AuthSettings.headers()` / `masked()` (آخر 4
    حروف بس)، والـ transport بيبعت الهيدر فعلًا (متقاس بـ
    `urlopen` مموّه)، وkatana بتاخده `-H`، والقيمة الكاملة مش موجودة
    لا في `run.db` ولا في الـ payload.

### الأرقام المقاسة بعد الجولة (`qa/tokens_measured.py`, `qa/perf_measured.py`)

| الحالة | النداءات | التوكنز |
| --- | --- | --- |
| التشغيلة الكاملة على الـfixture (عادي، `--explain` شغال في الـ self-test) | 3 | **4,362** |
| نفس التشغيلة من غير `--explain` (الافتراضي) | 2 | **2,229** |
| المحادثة الواحدة | 1 | **2,996** (15 عنصر) |
| أسوأ حالة مخططة بالحصص | 44 | **46,265** (11.6% من السقف) |

التشغيلة الكاملة: **11.86 ثانية**. الاختبارات: **641** (607 +
31 جديدة + تعديلات على اختبارات القرارات المتقاعدة). `qa/retest.py`
كان فيه خطأ كامن (`findings` مش متعرّفة في قسم `client_read`) —
اتصلح، والسكربت بيكمل دلوقتي (الـ differential لسه متخطي: الأدوات
مش موجودة في `/tmp/pd/bin`). `qa/real_model.py` اتحدّث للقرارات
النشطة بس (أسوأ حالة 44 نداء).


## جولة v1.6 — واجهة الترمينال، وسبب البطء بالدليل

المشغّل جرّب على Kali وقال: نص كتير ملوش لازمة، مفيش ألوان، مش
عارف الأداة شغالة ولا في أنهي مرحلة، والـ liveness على 9 هوستات
خدت ~3 دقايق ولسه مخلصتش.

### سبب البطء (root cause) — متقاس، مش تخمين

السبب الغالب: **الفحص المدمج المتسلسل**. على Kali بتاعته
ProjectDiscovery httpx متثبت باسم تاني (`httpx` + z) و`httpx`
العادي هو بتاع بايثون، فالأداة مكانتش بتلاقي httpx الحقيقي
وبترجع للفحص المدمج: لكل هوست، https وبعدين http، **بالتسلسل**،
وكل محاولة بـ timeout الزحف 15 ثانية. الحساب: 9 هوستات ميتة ×
2 × 15 = **270 ثانية** في أسوأ حالة — وهو اللي شافه (~3 دقايق).

المرشحين التانيين اتقاسوا وطلعوا مش السبب الغالب:

- **الـ rate limiter**: انتظار 0.5 ثانية بين https وhttp لنفس
  الهوست بس لو الرد جه أسرع من كده؛ على هوست ميت الـ timeout
  بيخلص بعد ما الانتظار يعدي، فمساهمته ~صفر في الحالة دي.
- **إعادة المحاولة (retry/backoff)**: مفيش إعادة على timeout
  الـ HTTP؛ لكن مهلة الأدوات الخارجية كانت 900 ثانية موحدة،
  والأداة المعلقة كانت ممكن تتعاد بنفس المهلة (اتصلح تحت).
- **DNS المتسلسل**: كل اسم `getaddrinfo` لوحده — مساهم حقيقي
  بس أصغر (0.5 ثانية × 9 = 4.5 ثانية في قياس صناعي)، واتعمل
  متوازي برضه.
- **`socket.setdefaulttimeout` العالمي** كان بيتلعب فيه من
  `resolve_name` — مش آمن مع التوازي، اتشال.

### الإصلاحات والأرقام قبل/بعد (قياس صناعي، نفس السكربت)

9 هوستات ميتة، كل محاولة scheme بتنام 1.5 ثانية وتفشل، httpx
مش موجود (المسار المدمج):

| القياس | قبل | بعد |
| --- | --- | --- |
| liveness، 9 هوستات ميتة | **27.06 ثانية** | **3.03 ثانية** |
| `tcp_scan`، 15 بورت × 0.3 ثانية | **4.50 ثانية** | **0.30 ثانية** |
| DNS، 9 أسماء × 0.5 ثانية | 4.50 ثانية (متسلسل) | 0.50 ثانية (متوازي) |
| أسوأ حالة حقيقية للـ liveness المدمجة | 9×2×15 = 270 ثانية | 2×5 = 10 ثواني (هوستات متوازية، probe timeout 5 ثواني) |

- فحوصات liveness المدمجة متوازية (thread pool بحد 20)، تطبيق
  النتائج وكتابة الحالة متسلسل بترتيب الأهداف. الـ probe
  timeout بقى 5 ثواني (`probe_timeout_s`) بدل 15، وبيوصل
  للـ fetcher و لـ httpx الخارجي (`-timeout 5`).
- DNS (wildcard/resolve) وportscan المدمج (هوستات وبورتات)
  وفحص الـ takeover الحتمي: متوازيين بحدود.
- مهلات الأدوات الخارجية لكل أداة: subfinder/naabu/nmap ‏300،
  dnsx/httpx ‏180، katana/Kiterunner ‏300 (كانت 900 موحدة)،
  والأداة اللي بتعلّق (`timeout`) علاجها STOP — مش بتتعاد.
- `tcp_timeout_s` من 5 لـ 2 ثانية.

### اكتشاف الثنائيات

أسماء بديلة لكل أداة ProjectDiscovery (`httpxz`/`httpx-pd`/
`pd-httpx` ونفس النمط للباقي)، وكل مرشح بيتحقق إن `-version`
فيه `projectdiscovery` قبل الاستخدام — Python httpx عمره ما
بيتنادى. تجاوز من `config.json`: `"tools": {"httpx": "httpxz"}`
(بيتحقق منه برضه ومش بيتبدل بصمت لو غلط). `doctor` بيطبع الاسم
والمسار: `httpx 1.6.0 (httpxz at /usr/local/bin/httpxz)`.

### الواجهة والـ checkpoint

بانر قصير مرة واحدة، ألوان ANSI (بتتقفل من غير TTY أو مع
`NO_COLOR`/`--no-color`)، عنوان مرحلة + تقدم حي
`[liveness] 4/9 hosts checked (host 1.2s)` + سطر نتيجة بالعدد
والثواني، heartbeat للأدوات الساكتة، تقدير النداءات سطر واحد
(الجدول مع `--verbose`/`--estimate-only`)، وكل تحذير سطر واحد.
الـ checkpoint بقى **قبل** المرحلة وبثلاث اختيارات:
`[y]es / [s]kip stage / [n]o stop` — التخطي بيتسجل في التقرير
(`coverage.skipped_stages` + سطر صريح في الـ Markdown)، والمراحل
اللي بعده بتكمل من غير بياناته ومن غير نتايج متخيّلة (متجرب
بتشغيلة fixture كاملة مع تخطي portscan).

الاختبارات: **667** (641 + 26 جديدة في `tests/test_console_ux.py`
وتعديلات على 3 اختبارات لمعنى الـ checkpoint الجديد). لسه مش
متجرب على Kali الحقيقي: اسم ثنائي httpx الفعلي عنده، وkatana/
Kiterunner/Subzy الحقيقيين.

## إصلاح تجميد Kali عند الـ portscan — nmap من غير `-p`

المشغّل قال إن مرحلة الـ portscan بتجمّد Kali حرفيًا. السبب اتلقى
في الكود، مش في nmap نفسه:

- `PortScanStage` كان بينادي nmap بـ `-sV --version-light -T3
  --max-retries 2` **من غير `-p`**، فـ nmap بيفحص أعلى 1000 بورت
  افتراضيًا مع فحوصات خدمة `-sV` — فوق الاكتشاف اللي naabu/السكان
  المدمج عملوه أصلًا وعرفوا منه البورتات المفتوحة بالظبط. على VM أو
  هوست مفلتر/CDN ده تقيل كفاية إنه يجمّد Kali.
- الحلقة كانت `break` بعد أول هوست عنده بورتات، وبعدين نتيجة الهوست
  ده تتطبق على كل الهوستات — باقي الهوستات عمرها ما خدت إصدارات
  خدمة، والتحليل كان بيقرا ملف الـ stdout النصي بدل ملف الـ `-oX`.
- مفيش `--host-timeout` ولا سقف `--max-parallelism` ولا `-Pn`
  (الهوست معروف إنه حي) ولا `--open`.

### الإصلاح

- `nmap_service_args(ports)` بقت بتطلب قايمة البورتات المفتوحة
  إجباريًا (فاضية = خطأ، مش "افحص أعلى 1000"): `-Pn --open -sV
  --version-light -T3 --max-retries 2 --host-timeout 60s
  --max-parallelism 10 -p <list>`.
- نداء nmap واحد لكل هوست عنده بورتات مفتوحة، **بالتسلسل** (مش
  عمليات متوازية)، تقدم حي `[portscan] 2/5 nmap hosts (host, 3
  ports)`، وكل هوست بيتحلل من الـ XML بتاعه هو. الهوست اللي مفيهوش
  بورتات مفتوحة مبيتندهلوش nmap أصلًا.
- فشل أو timeout على هوست = سطر ملاحظة واحد والمرحلة بتكمل
  بالبورتات اللي اتلقت؛ الدمج مبيحذفش بورت اكتشفه naabu/المدمج حتى
  لو nmap مرجعوش. سقف تنفيذ 90 ثانية للنداء فوق `--host-timeout 60s`.
- السكان المدمج: سقف إجمالي 50 سوكيت `connect()` متزامن عبر كل
  نداءات `tcp_scan` (`TCP_SCAN_MAX_SOCKETS`)، عشان هوستات متوازية ×
  بورتات متوازية متضربش في بعض وتخلّص الـ file descriptors في
  تشغيلة 200 هوست.

اختبارات جديدة في `tests/test_portscan_nmap.py`: وسائط nmap فيها
`-p` بالبورتات المفتوحة بالظبط و`-Pn` و`--host-timeout`، مفيش نداء
لهوست من غير بورتات، هوستين كل واحد بخدماته، timeout/فشل nmap
بيكمل المرحلة والبورتات سليمة، وسقف السوكيتات متقاس بالتوازي.

## الدقة مقابل السرعة — تدقيق تغييرات v1.6 والـ portscan

المشغّل سأل: هل السرعة أثّرت على دقة النتائج؟ التدقيق لقى إن الإجابة
كانت "أيوه، في أماكن" — واتصلّحت، مش اتبرّرت:

| التغيير | الحكم | الإصلاح |
|---|---|---|
| توازي liveness/DNS/tcp/takeover | آمن بعد إصلاح | النتائج بتتطبق بترتيب الأهداف مش ترتيب الإكمال، والملاحظات كمان؛ worker بيقع = هوسته بس unchecked ومتسمّي، مش بيضيّع الباقي ولا بيتلبّس FILTERED/NXDOMAIN. اختبار parallel == sequential. |
| probe timeout 15→5 ثواني | كان بيضيّع هوستات بطيئة | scheme عمل timeout بيُعاد مرة واحدة بـ 15 ثانية (`probe_retry_timeout_s`)؛ الرفض (RST) إجابة ومبيُعادش، فالهوستات الميتة لسه سريعة. |
| httpx `-timeout 5` | كان بيضيّع هوستات | أي هوست httpx مردّش عليه بيُعاد فحصه بالـ builtin probe مع إعادة البطيء، بدل ما يبقى FILTERED من غير نظرة تانية. |
| tcp timeout 5→2 ثانية | كان بيضيّع بورتات بطيئة | `tcp_probe` بيفرّق open/closed/timeout؛ اللي عمل timeout بس بيُعاد فحصه بـ 5 ثواني (`tcp_recheck_timeout_s`)، المرفوض لأ. |
| nmap على البورتات المفتوحة بس | حد تغطية موثّق | ملاحظة التغطية أول ملاحظة في المرحلة: naabu top-100 (CDN: ‏80,443 بس) أو قايمة builtin الـ 15 بورت بالاسم؛ أي بورت برّه دول **NOT checked** صراحة، مش false negative ساكت. |
| سقف 50 سوكيت | آمن | السقف بيأخّر الـ probes في طابور، وانتظار السيمافور برّه مهلة الـ connect، فمبيحوّلش بورت مفتوح لـ timeout. متقاس باختبار. |
| مهلات أدوات 180/300 وSTOP بدل إعادة التعليق | كان بيضيّع نتائج جزئية | الـ stdout الجزئي بتاع الأداة اللي علّقت بيتحفظ وبيتفسّر (subfinder/dnsx/httpx/naabu/katana)، واللي متفحصش بيُعاد بالمسار المدمج أو بيُسجّل incomplete. قبل كده الـ partial output كان بيترمي. |
| DNS مؤقت (EAI_AGAIN) | كان false negative وfalse positive | `resolve_status` بيفرّق nxdomain عن temporary/error مع إعادة واحدة؛ المؤقت بيبقى unchecked مش NXDOMAIN، وفي فحص الـ takeover بيبقى inconclusive مش suspect. |

### تحذيرات صريحة بدل النجاح السريع الكاذب

من تشغيلة حقيقية: enumerate خلصت `1 item in 0.0s` (الأبيكس بس،
subfinder مش على PATH الـ root) وشكلها نجاح سريع. دلوقتي أي fallback
أو نتيجة جزئية بيطبع سطر تحذير واضح وقت ما يحصل (`[!] [enumerate]
subfinder did not run ... only the apex will be scanned. Check PATH /
run zer0x doctor`)، وسطر نتيجة المرحلة بيقول `INCOMPLETE: ...`.
نفس الشيء لـ dnsx/naabu/httpx/katana/nmap، وللـ AI لو config.yaml
مش موجود (`AI off: ... deterministic run only`) بدل تقدير نداءات
لموديل مش هيتنده.

## تجميد Kali عند الـ crawl — حدود موارد، مش حدود وقت

المشغّل قال إن الجهاز كراش عند مرحلة crawl بهوست واحد، ورفض صراحة
حلّ حدود الوقت: موقع فيه لينكات كتير بيحتاج دقايق شرعيًا، وحد الوقت
بيضيّع نص الشغل. فمفيش crawl-duration cap ولا تقصير مهلة كإصلاح.
السبب الجذري كان موارد مش وقت:

- `subprocess.run(capture_output=True)` كان بيحمّل stdout الأداة كله
  في الـ RAM وبعدين يكتبه ملف؛ katana من غير سقف URL فالمخرجات
  مفتوحة.
- `parse_katana_jsonl` كان بيقرا الملف كله بـ `read_text` وبيحتفظ
  بالسجلات الخام (بما فيها الـ bodies).
- سقف الصفحات (25/150) كان بيتطبق بعد ما katana يرجع بس، وباكتات
  JS/files/API في الـ ingest كانت من غير سقف أصلًا.

الإصلاح حدود موارد مع الحفاظ على التغطية:

- مخرجات كل أداة خارجية بتتستريم لملف (مش RAM) بسقف بايتات
  (32MB افتراضيًا، katana ‏64MB)؛ عند السقف مجموعة العمليات كلها
  بتتقتل (أطفال katana/headless مبيعيشوش بعدها)، والجزئي بيتحفظ
  وبيتسجل `truncated` — إيقاف أمان على استنزاف موارد، مُعلن
  بالأعداد، مش حد ساعة ساكت.
- katana rows بتتفلطح سطر بسطر (`iter_katana_rows`) والـ raw bodies
  بتترمي فورًا؛ الملف الخام بيُختصر بعد التفسير فمبيملّاش الديسك.
- الـ ingest تدريجي: dedupe أثناء الوصول، سقوف باكتات، وكل URL
  محسوب: kept أو duplicate أو out-of-scope أو truncated بعدد صريح
  في الملاحظات. اختبار 60 ألف URL: streaming بذاكرة محدودة
  (tracemalloc peak أقل من 30MB) و25 صفحة kept و59,975 not kept
  مسجلين بالعدد.
- نفس سقف المخرجات على subfinder/httpx/naabu/dnsx وغيرهم، وتفسير
  JSONL بقى streaming بسقف صفوف.
- rate/concurrency بتوع katana (2 و2) زي ما هما وبيتبعتوا فعلًا من
  `katana_args`؛ مفيش flags جديدة مخترعة لkatana.

### تحقق الأدوات: بانر subfinder الحقيقي

من `doctor` على Kali المشغّل (root): httpz/katana/dnsx/naabu/nmap
كلهم ok، لكن subfinder الحقيقي 2.17.0 اترفض لأن مخرجات `-version`
بتاعته مفيهاش كلمة `projectdiscovery` — وده سبب إن enumerate لقت
هوست واحد. التحقق بقى لكل أداة بدليل: `projectdiscovery` بيعدّي
دايمًا، وsubfinder/katana/dnsx/naabu بيعدّوا ببانر بيذكر اسم الأداة
مع semver. httpx مستثنى عمدًا: Python httpx بيذكر اسمه وإصداره
برضه، ولازم يفضل مرفوض (متجرب). ثنائي غلط عشوائي تحت اسم
subfinder بيترفض برضه (متجرب).

## Liveness false positives (9 "working", 2 real) + crawl on dead host

Live evidence: enumerate found 9 subdomains, liveness called all 9
working (operator verified only 2 really serve), crawl worked on
the two live sites and froze Kali on the next, dead one. Root
causes, each verified in code:

1. **Wildcard baseline skipped when dnsx ran.** Real dnsx JSON has
   no reliable `wildcard` field, so `wildcard_ips` stayed empty on
   the dnsx path: names resolving only via the wildcard were marked
   RESOLVED. Fix: the random-label DNS baseline always runs, and
   names dnsx omits (NXDOMAIN vs `-auto-wildcard`-filtered) are
   resolved builtin to tell the two apart.
2. **No HTTP wildcard/default-vhost baseline.** Shared-hosting/CDN
   edges answer one generic page for any Host, so dead names got a
   real HTTP response and read ALIVE. Fix: one random-label HTTP
   probe; a host whose answer is identical (status + body hash, or
   status + title + server) is `wildcard_suspect`, recorded, and
   excluded from portscan/crawl. Apex is exempt.
3. **4xx counted ALIVE.** `_apply` only demoted >=500, contradicting
   its own docstring (http_error = 4xx/5xx). A generic 404/403 was
   "working". Fix: >=400 is `http_error` (CDN 403/429/503 is
   `challenged` first). ALIVE now means a distinct 2xx/3xx answer.
4. **httpx failed rows became fingerprints.** `failed`/`error`/
   status-0 rows were parsed, so the host looked answered-for and
   the builtin recheck never ran. Fix: skipped in the parser; the
   caller rechecks. Bare `cdn: true` now reads as CDN for challenge
   detection.
5. **Crawl consumed unvalidated hosts.** HTTP_ERROR was crawlable,
   katana ran `-fs rdn` (wandering into dead sibling subdomains
   whose URLs ingest discarded anyway), a katana failure fell back
   to the builtin crawler re-attacking the same dead host, and the
   executor's `retry_headless` remedy could launch browsers outside
   the crawl plan's cap. Fix: crawl only ALIVE (+ CHALLENGED, one
   headless attempt/host, run-wide cap, warned, sequential);
   `-fs fqdn` always; katana `-timeout 10` per request (not a
   crawl time limit); katana failure = host skipped in one line,
   no builtin retry (builtin only when the binary is missing);
   executor never launches headless.
6. **"9 items" read as "9 working".** Liveness/crawl artifacts now
   carry a summary (`2 alive, 7 wildcard_suspect of 9 checked ...`)
   printed on the stage-done line and in notes.

### Stage-boundary validation (verified 11-stage flow)

Principle: if one stage's output is wrong, every later stage is
wrong, so each stage validates its input and says so in one line
instead of producing confident-looking wrong output.

| Stage | Consumes only | Suspect/empty input |
|---|---|---|
| scope | apex + scope gate | refused apex raises, nothing runs |
| enumerate | subfinder/crt.sh names, gate-checked, capped | subfinder missing/0 names: loud warning, apex-only stated |
| wildcard | enumerated names + random-label baseline (always) | temporary DNS = unchecked, never NXDOMAIN |
| resolve | RESOLVED/WILDCARD_SUSPECT hosts | takeover only on real CNAME evidence |
| liveness | RESOLVED/WILDCARD_SUSPECT + HTTP wildcard baseline | alive = distinct 2xx/3xx; summary counts by state |
| portscan | ALIVE/HTTP_ERROR/CHALLENGED only | excluded states named; empty = nothing scanned, stated |
| crawl | ALIVE (+CHALLENGED capped headless) only, `-fs fqdn` | excluded hosts named; katana failure skips host, no retry |
| js_analysis | bundles collected from proven hosts, in scope | skipped bundles counted; empty stated |
| api_discovery | collected pages/endpoints/JS; spec probes only to answering/discovered hosts | non-answering hosts skipped and named |
| correlate | answering hosts for grouping/scoring | silent hosts unscored, ungrouped |
| report | state only | answering vs silent totals kept separate |

Tests: `tests/test_liveness_crawl_boundary.py` (9-host scenario:
2 alive / 7 wildcard_suspect; CDN 403 challenged; distinct 404
http_error; silent filtered; dnsx-without-wildcard-field; crawl
skips dead host, moves on, no builtin retry). No time limits were
added as a fix, per operator instruction.

## Research adoption (v1.7) — BBOT / reconFTW / Osmedeus / puredns / PD

Source: `research_notes/recon-tools-pipeline-techniques-20261211-1059`
(web-derived; flags verified against codebase conventions, not assumed
present on the operator's Kali). Adopted, lowest-risk first, without
changing stage order, `-d`/`-s`, the y/s/n checkpoint, or the ALIVE
definition (distinct 2xx/3xx vs the wildcard baseline):

1. **Per-stage manifest** (reconFTW checkpoints + report.json, Osmedeus
   run records): `zer0x/manifest.py`. Every stage records counts
   in/out, completeness complete|partial|truncated|skipped|failed +
   reason, "X of Y checked" where a denominator exists, and each tool
   invocation (logical name, verified version, redacted command -
   auth header values and key-shaped strings masked, exit code,
   duration, truncated flag). Surfaced in report coverage table +
   JSON and the CLI finish line.
2. **Bounded delta loop** (BBOT's feedback critique, reconFTW delta
   probes): `zer0x/delta.py`. Names discovered mid-run (crawl
   other-host URLs, pre-crawl discovery, JS backend hosts/API bases,
   endpoint raw URLs) re-enter ONCE at resolution + liveness between
   api_discovery and correlate. Scope-gated in Python, exact-deduped,
   capped at 50 and by max_hosts, excess recorded in
   `state.delta.skipped_names`. No recursion; delta hosts are probed
   only, not crawled/portscanned this run (stated in report). Skipped
   entirely in `-d` scope-only mode and when the operator skipped
   liveness. Orchestration, not a 12th stage.
3. **Exact-duplicate-only URL removal** (operator rule, overriding the
   research's uro shape dedup / katana `-iqp`/`-fsu`/`-pcs`): only
   byte-identical URLs are removed, count recorded in crawl notes.
   `crawl.split_urls` no longer normalises trailing slash/fragment/
   case - `/a` vs `/a/`, `?id=1` vs `?id=2`, `/users/1` vs
   `/users/2` are all kept. Endpoint grouping (`endpoint_key`) still
   groups for the inventory but keeps every raw URL.
4. **Per-host crawl checkpoint** (reconFTW markers):
   `state.crawl_completed_hosts`; a host ingested + saved is not
   re-crawled on resume. Per-host katana rate already existed
   (`rps_per_host`); no time limits added.
5. **Portscan on deduplicated IPs** (reconFTW/BBOT/PD): naabu targets
   unique IPs (hostname fallback when unresolved), ports attributed
   to every host sharing the IP with a note; nmap once per unique
   (IP, open-port set), findings merged into all sharing hosts.
   Cross-stage concurrency was already capped (shared ConcurrencyGate
   + sequential stages + sequential nmap); documented, not re-capped.
6. **Adaptive rate** (reconFTW halve/recover): GovernedClient now
   wires 429/503 into `HostRateLimiter.note_response` (it existed
   unwired); interval doubles on backoff, recovers x1.2 per success
   (was instant reset - test updated intentionally), events recorded
   on the limiter -> `state.adaptive_rate_events` -> report. Plain
   403 is NOT wired (often a real app answer; hard-blocking loses
   coverage). httpx now receives `-rl <global_rps>` (builder already
   supported it).
7. **Auditable rejects** (puredns `--write-wildcards`, BBOT
   `_wildcard.*`): report payload `rejects` + Markdown table list
   EVERY non-answering host (wildcard_suspect, filtered, nxdomain,
   out_of_scope, blocked, discovered/unchecked) with state, reason,
   sources, IPs. Previously wildcard_suspect/resolved/discovered/
   out_of_scope/blocked appeared in neither `hosts` nor `silent`.

Deliberately NOT adopted: shape/simhash dedup and katana similarity
flags (drop distinct URLs - operator rule; also unverified on katana
1.8.0), crawl time limits (operator rule), BBOT recursive event
architecture / Axiom fleet (would break the workflow), LLM candidate
generation or reporting changes (AI stays at the edges with existing
caps), dnsx `-auto-wildcard` and other unverified flags, HackerOne
export / diff mode (previously rejected by operator).

Tests: `tests/test_research_adoption.py` (10 new). Intentional test
updates: `test_crawl.py` trailing-slash collapse -> exact-only rule;
`test_limiter.py` instant reset -> gradual x1.2 recovery. Full suite:
719 passed (was 709). Untested on real Kali: delta pass against a
real target, manifest versions from real binaries, naabu IP targets.

## Major-fix round (live run_08102f0655c2) + E2E proof

Root cause of katana exit -9: -9 is SIGKILL, not our output cap (125)
or timeout (124) - the kernel OOM-killed katana on the large site
(-jsl is documented memory-intensive; JSONL carried full response
bodies we discard anyway), and `_rows_from_tool` then DISCARDED the
partial rows it had already parsed. Fixes: katana `-ob -or`
(omit body/raw, verified flags), partial rows always kept and
recorded truncated with counts, zero-row failure falls back to the
bounded builtin crawler on proven-alive hosts, JS harvest from
homepages/collected pages and API discovery from page links/spec
paths independent of katana. Report is now English (Arabic RTL
broke terminal rendering); explain/liveness/fingerprint-count
contradictions fixed; public page links are not unauthenticated
findings; crt.sh/Wayback CDX allowed as passive third-party queries;
waybackurls/gau missing warned once.

E2E evidence (fixture extended: 232-URL sitemap, JS secrets/backend,
OpenAPI with parameters, jQuery 3.4.1 CVE):
`python -m zer0x self-test --out /tmp/zer0x-e2e` ->
hosts 1, answering 1, endpoints 4, findings 12, secrets 8,
cve_candidates 20, pages 236, js_assets 2, parameters 7 (4 site,
3 API: page/q/status from spec), js_backend api_bases
[https://fixture.invalid/api/v1], English report with API surface
section. Katana-killed simulation in
tests/test_major_fix_e2e.py: exit -9 with 3 partial rows -> all 3
kept, truncated note recorded.

## v1.9 critique-fix round (live run_f81ca8c57d8d) + E2E proof

Adopted from the user's engineering plan: lean katana (no -jsl
jsluice, -jc only, -mrs 1MiB, -retry 0, -c 1 -p 1, -kf off in plan),
lighter katana retry tier (-d 2 -c 1 -p 1, no JS parsing, chunked
seeds <=50) before builtin streaming augment (100 pages), peak child
RSS recorded; explicit seed wordlist always on proven-alive hosts
(admin/auth/settings/payment/wallet/account/me/dashboard/profile/
register/signup/api-docs/swagger/.well-known + hreflang locale
variants of core paths), bundles harvested even from 401/403;
dangerous_sink framework exclusion + medium only with user-input
nearby else info + apex/www dedupe; secret minified-fragment filters,
unknown entropy >=4.2/len>=20, headline confirmed+likely only,
unknown candidates separate WITH full values; template-aware endpoint
extraction, {param}{param} to needs-manual-recheck; real parameter
names only; backend hosts real only; pages are not API endpoints.
Secret values VISIBLE in full by default in report/export/scan-js
(operator rule: judge real-or-garbage at once), do-not-share warning,
mode 0600, --mask-secrets opt-in.
Rejected: --cookie/--auth-header CLI flags (process list + shell
history leak); auth stays config.json-only, masked in notes/manifest,
never in run.db. AST parser rejected (heavy dependency; template-
aware extractor covers the observed failures). Entropy 4.5-5 for all
candidates rejected (hex keys max ~4.0; applied to unknown only).

E2E: `python -m zer0x self-test --out /tmp/zer0x-e2e-v19` ->
hosts 1, answering 1, endpoints 11 (api_endpoints 11, site 0,
recheck 0) incl. seeded /api/admin/auth/login, /api/auth/login,
/api/auth/otp/verify, /api/wallet/balance,
/api/settings/payment/methods, /api/me/kyc, /api/commissions;
findings 9 (no framework dangerous_sink), secrets 3 (confirmed 1,
likely 2, unknown candidates 1 separate), pages 246, js_assets 4,
seeded 33 known pages / 9 answered / 1 new bundle, builtin crawl
completed (katana absent here). Full suite: 733 passed.
Untested: real katana on Kali against the large site (lighter tier +
no-jsl is the OOM fix; needs his retest), authenticated crawl live.

## Coverage audit of v1.9 lean katana (2026-12-11)
User concern: lean settings must not weaken crawl or ignore things.
Audit found real gaps, all fixed (tests/test_coverage_audit.py):
1. -jsl off: -jc + own JS analysis covered API endpoints, but page
   routes existing only inside JS (router.push/href strings, what
   jsluice surfaced) were dropped. Now extract_js_routes records
   them as pages (source="js_route"), scope-checked.
2. -kf off: pre-crawl ingested robots/sitemap, but sitemap fetch
   capped 200KB, pre-crawl list capped 500 URLs, and sitemap
   indexes were not followed - whole sections could vanish.
   Now 2MB fetch, 5000 cap (accounted), index recursion depth 2.
3. -mrs 1MiB truncated large pages/bundles in katana; raised to
   4MiB (concurrency 1 = one response in RAM). Own bundle fetch
   cap 2MB lost bundle tails; raised to 8MB, truncation noted.
4. Fallback -d 2 only on kill/truncate/<10 rows; normal crawl
   stays depth 3 (tested). Fallback seeds from seeded+sitemap,
   then builtin augment - sections preserved.
5. -c 1 -p 1: slower only, BUT the 300s executor timeout would
   clock-truncate a slow crawl - a time limit. Removed for crawl
   (timeout_s=None = no deadline); per-request -timeout 10 and
   output byte cap still bound a hung/flooding tool.
6. Seeded pages use probe budget, not crawl page cap (verified
   in code: kind="probe").
E2E after audit: endpoints 11, findings 9, secrets 3, pages 247
(was 246, +1 js_route), js_assets 4 - no regression.

## v1.9.1 crawl throughput / double-crawl fix (live 16k-URL run)

- Root cause of "(timeout cap)": `RecordingToolRunner` stripped
  `timeout_s=None` kwargs, so `SubprocessToolRunner` re-applied its
  300s default deadline. The audit removed the crawl timeout in the
  stage, but the wrapper silently put it back. Fixed: `timeout_s=None`
  is forwarded (no deadline). Regression test pins it.
- Double crawl: truncation triggered a lighter katana re-crawl plus
  builtin augment (16616 + 12099 rows on the same site). Now ONE
  katana invocation per unique host content; a host with >=10 rows
  is never re-crawled, partial rows kept/counted/saved. Builtin
  augment only when katana found <10 rows.
- Duplicate hosts: www vs apex with identical body hash (or redirect
  into the other) detected before crawl - canonical host crawled
  once, duplicate recorded in report (`duplicate_hosts`), distinct
  results kept. After-crawl filter: duplicate-host JS bundles with
  the same path merged/analysed once, secrets/endpoints counted once.
- Throughput: katana `-rl 20 -c 10` (was `-rl 2 -c 1`: 946s+ and
  unfinished). Memory bounded by `-mrs 4MiB` (~40MiB in flight),
  no `-jsl`, output streamed to disk. Configurable:
  `--crawl-rate` / `--crawl-concurrency`.
- Ingest: rows prioritised API > JS > files > seeded/unique-section
  pages before caps; full exact-deduped URL list saved to
  `crawl-urls-<host>.txt` in the run folder; progress shown during
  ingest and heartbeat shows host/rate/concurrency.

## Self-update (zer0x update / update.py)

- ZIP folder (no .git) converts in place: git init + origin + fetch +
  reset to origin/main. Untracked/ignored files (config.yaml,
  config.json, zer0x-run/, run.db, ai-cache.json, local notes) are
  never touched; colliding differing files are backed up to
  .zer0x/backup-<ts>/ first.
- Later updates fast-forward only; modified tracked files stop the
  update and are listed, --force backs them up then proceeds.
  --rollback resets to the head recorded in .zer0x/last-update.json.
  --check fetches and reports behind-count + commit list, changes
  nothing (a check in a ZIP folder removes the .git it created).
- Auth is git's (credential helper / SSH / gh auth login); the tool
  never asks for or stores a token. Fetch failure = one line saying
  to log in once. No update check on normal runs (no phone-home,
  no network delay) - checking is explicit.
- After update: fresh-interpreter import + version check, optional
  --self-test. Version before -> after and incoming commits shown.
- tests/test_updater.py (5): ZIP conversion preserves config/runs/
  notes, check-behind, modified detection + force backup, rollback,
  version reporting - local bare-repo fixture, no network.

## URL-joining fix (nested static/chunks)

- Live pattern: `/ar/ads/static/chunks/static/chunks/static/chunks/x.js`
  - a Next.js chunk reference resolved against the page path instead
  of the origin root, duplicating `static/chunks/` per hop and
  wasting crawl budget on hundreds of corrupt 404/status-0 URLs.
- New `zer0x/urlresolve.py` is the one resolver: RFC 3986 `urljoin`
  for root-relative / protocol-relative / absolute / page-relative
  references; framework assets (`static/chunks/` -> `/_next/static/
  chunks/`, `_next/`, `_nuxt/`, `_app/`, with `./`/`../` stripped)
  always from the origin root. Ordinary page-relative links stay
  page-relative.
- Wired into: builtin crawler link extraction (JS harvest + seeded
  pages ride on it), robots/sitemap parsing, pre-crawl discovery
  (incl. Wayback history), `split_urls`, katana-row ingest, endpoint
  construction, form-action resolution. Audit found no other manual
  page-path joins; seed/spec URLs are origin + root path by design.
- Already-corrupt URLs are repaired at every boundary (katana rows,
  pre-crawl, split, JS-stage state sweep incl. DB row deletion) and
  counted in stage notes; never inventoried, fetched, or counted as
  distinct real URLs. Repair duplicates merge into exact-duplicate
  accounting. Clean `/static/chunks/x.js` at root and ordinary paths
  untouched.
- tests/test_url_joining.py (8): exact bundle resolution from
  `/ar/ads/`, RFC reference kinds, multi-hop non-nesting in builtin
  crawl, split repair+count, robots, corrupt katana rows, corrupt
  pre-existing state swept before JS fetch.
- E2E self-test unchanged: endpoints 11, findings 9, secrets 3,
  pages 247, js_assets 4.

## zer0x clean (delete generated outputs)

- `python3 -m zer0x clean` deletes generated outputs only: run
  folders (zer0x-run, zer0x-selftest; --all for every run folder
  found, --out DIR repeatable for named ones), reports, run.db,
  crawl-urls lists, ai-cache.json, tool artefacts, __pycache__ /
  .pytest_cache. Lists targets with sizes/counts first, asks [y/N]
  (--yes skips, --dry-run only lists), one-line freed summary.
- Never deletes config.yaml/config.json (even inside a run folder),
  tool code, README, .git, .zer0x, .venv, or the tool folder itself
  even when named via --out. Doubtful paths are kept and listed.
- tests/test_clean.py (4): outputs-only deletion with config/code/
  operator files intact, dry-run and declined confirmation delete
  nothing, --all/--out run folders, tool-folder/config protection.

## Phase-1 audit fix (points 1-7, 10, 11) + public-key benchmark

Each claim was checked against the code first. Verdicts and fixes:

1. **Auth leak to passive services - REAL, fixed.** One shared transport
   carried config Authorization/Cookie to crt.sh/Wayback via
   `GovernedClient.passive()`. Now separate target/external transports in
   `runner.build_context`, explicit per-request header sets in
   `zer0x/http.py`: auth only on in-scope target requests, `{}` on every
   passive/external request (even with a legacy shared transport).
2. **Redirects not revalidated - REAL, fixed.** urllib auto-followed and
   forwarded headers cross-host. The transport now returns 3xx unfollowed;
   `GovernedClient` follows manually (max 10), scope-checks every hop,
   strips auth on host change / https->http downgrade, records the chain
   (`Response.redirect_chain`, request records), and returns the 3xx
   itself (hop recorded, never requested) when a redirect would leave
   scope or the passive allowlist. Same-host crawling unchanged.
3. **DNS first-IP-only - PARTLY REAL, fixed.** Builtin `getaddrinfo`
   already collected all addresses; dnsx asked only `-a` (no AAAA) and
   portscan/naabu/nmap/builtin used `ips[0]` only. Now dnsx asks
   `-aaaa`, the parser merges+validates all A/AAAA, `host.ips` unions
   every source, portscan targets every deduplicated address (ports
   unioned per host), nmap groups per (address, port-set), IPv6 infra
   grouping is /64, and the report payload lists all IPs/CNAMEs for
   answering hosts (rejects/export already did).
4. **API scope classification - REAL, fixed.** External API hosts were
   spec-probed and Kiterunner-scanned whenever not scope-only (the HTTP
   gate refused the probes, but Kiterunner bypasses it). Every API base
   and endpoint host is now classified uniformly
   in-scope/external/unknown (`apidetect.classify_api_base/host`);
   external/unknown are documented only - never spec-probed, endpoint-
   probed or Kiterunner-scanned in any mode - with the decision noted.
   This intentionally reverses the old "external spec is checked"
   behaviour; its tests were updated to the new policy.
5. **Endpoint identity lacks host - REAL, fixed.** `endpoint_key` is now
   `METHOD scheme://host:port/path?params`, path case preserved
   (`/api/Admin` != `/api/admin`). Relative JS paths inherit the bundle's
   scheme (no phantom https duplicate of an http endpoint); duplicate
   hosts canonicalise to one endpoint. Old run.db files load tolerantly:
   legacy `METHOD /path` keys are rekeyed from raw URL/host on load and
   finding/parameter/surface references remapped.
6. **`from_js` origin mutation - REAL, fixed.** The loop-shared `origin`
   variable made every local endpoint after an external one external.
   Origin is per-endpoint now; both orders tested.
7. **Response size limits - REAL, fixed.** `_fetch` dropped `max_bytes`
   (JS 8MB limit silently became the transport's 2MB, truncation
   undetectable). Limits now flow explicitly through every governed
   method; `Response` carries bytes read / limit / truncated /
   content-type / final URL / redirect chain (transport reads limit+1,
   so exact-fit is not truncation). Truncated JS bundles are marked
   partial on the asset, in stage notes and in the report inventory;
   truncated spec/probe reads are noted, never silent.
10. **Cleaner `--out` ownership - REAL, fixed.** Any named folder was
    deletable. Run folders now carry a `.zer0x-run.json` marker written
    at creation (run + self-test); `clean` only deletes marker folders
    or legacy folders with run.db + report/ai-cache/crawl-urls evidence
    (documented in `cleaner.py`). Name alone / `--out` alone is refused
    and listed as kept; dry-run/preview unchanged; config never deleted.
11. **Sensitive file permissions - PARTLY REAL, fixed.** Report/export
    were already 0600 (now always, masked or not); run dir, run.db
    (+WAL/SHM) and ai-cache were not. Now run dir 0700, those files
    0600 (`zer0x/perms.py`, POSIX best-effort). Secret values remain
    visible in the report, as the operator requires.

Benchmark (generic patterns only, no client data): public site keys -
captcha site keys by name/context and publishable (`pk_live_`) keys -
are classified `public_site_key`, excluded from secret/unknown counts
and from AI candidate triage; a captcha *secret* key stays a secret.
Seeded admin/auth/OTP/wallet endpoints are found; framework-file sinks
and framework secret noise stay unreported (existing tests + new ones).

Tests: `tests/test_phase1_audit.py` (24) covers every point above plus
the benchmark patterns. Existing tests updated where behaviour
intentionally changed: hostful endpoint keys, external-API documented-
only, cleaner ownership, urllib opener capture point. Full suite: **785 passed** (baseline 761; +24 new), 0 failed.

## Phase-2 audit fix (points 8, 9, 14, 15, 19) + benchmark scope note

Benchmark scope (corrected): the benchmark is about detection/check
*features* for a later phase (admin-panel surface, username-enumeration
surface, OTP policy signals, public-endpoint rate-limit signals,
CSP/security headers, source maps, exposed files, public-by-design key
classification, positive controls) - safe, read-only, evidence-based,
generic patterns only. This phase does not implement those checks; it
keeps the interfaces they will feed: per-endpoint `auth_context` /
`auth_evidence` / `probe_status`, JS `source_class` /
`dynamic_candidate`, challenge `classification` + `evidence`, and
decomposed CVE match evidence, all in state, report payload and export.
Report changes here only present those results clearly (probed counts,
auth-evidence counts), no report-structure cosmetics.

Each claim was checked against the code first. Verdicts and fixes:

8. **API auth classification - REAL, fixed.** `classify_probe` called
   every 2xx auth="none" even when the request carried config
   Cookie/Authorization, and `ApiSurface.active_tested` was set from
   `api_active` config + scope, not execution. Now three separate
   facts per endpoint: `auth_context` (authenticated/unauthenticated/
   unknown - was auth sent, from the governed client's auth set or
   config), `auth_evidence` (authenticated_success /
   unauthenticated_success / authentication_required / unknown;
   401/403, WWW-Authenticate kin, login redirect incl. followed
   redirect chains), and `probe_status` (probed/failed/not_probed_*).
   `auth="none"` is earned only by unauthenticated success or a spec
   declaring no security; an authenticated 2xx keeps a declared
   requirement or "unknown", never "public". Unauthenticated findings
   and open-endpoint risk require unauthenticated_success + probed.
   `active_tested` counts endpoints actually probed and answered
   (`probed_endpoints`/`total_endpoints` on the surface, in report and
   export; legacy config-derived values with zero probes read as not
   probed). Found while fixing: probe URLs with an explicit port had
   their scheme rewritten to https, so fixture probes failed and the
   failure was masked by spec-declared auth - explicit-port URLs now
   keep their scheme, and absolute JS URLs keep scheme/port identity.
9. **Portscan/naabu - REAL (worse than claimed), fixed.** First-IP-only
   was already fixed in phase 1 (verified: all A/AAAA targeted,
   deduplicated, ports unioned). The shared naabu invocation appended
   `-ports 80,443`: verified against naabu's documented flags, there
   is no `-ports` flag (it is `-port`/`-p`), and `-exclude-cdn` alone
   restricts CDN IPs to 80/443. Now per-target argument builder
   (`naabu_args_for_target`) with one invocation per CDN-classification
   group in the same run: CDN targets (every host sharing the target
   CDN-classified) get `-p 80,443 -exclude-cdn`; non-CDN targets get
   the full `-top-ports 100` with no restriction; operator opt-out
   gives everyone the full set. Actual command and port settings per
   group are recorded in stage notes, and each invocation is recorded
   in the manifest by RecordingToolRunner.
14. **JS/OpenAPI discovery - REAL, fixed.** JS extraction was one regex
   (fetch/axios/.open with the URL as first argument, so
   `xhr.open("POST", url)` was missed entirely). Now a small balanced
   scanner (no AST dependency): fetch (incl. options method),
   XMLHttpRequest.open(method, url), axios verb/config/request,
   $.ajax config + $.get/$.post/$.getJSON (jQuery too), template
   literals and concatenation. Every endpoint records `source_class`
   (static_string/fetch/xhr/library/dynamic_candidate); a dynamic base
   or partial-segment skeleton is a `dynamic_candidate` for manual
   recheck - UNKNOWN confidence, never probed, never headline-counted,
   and a bare variable invents no endpoint. OpenAPI: `servers` with
   variables (default/enum; unresolved documented, never probed),
   relative servers resolved against the spec, path/operation server
   overrides, Swagger 2 host/basePath/schemes, scheme/host/port from
   the server URL in endpoint identity, $ref parameters/requestBody/
   schemas (body property names are parameters), securitySchemes
   recorded with type/scheme; an external server is documented only
   (uniform scope classification in the stage, never probed).
   Seeded generic admin/auth/OTP/wallet discovery kept working.
15. **OSV/CVE matching - REAL, fixed.** Open-ended ranges
   (introduced, no fix) were dropped in `_advisory_from_entry`; the
   feed importer collapsed each OSV range to its first
   introduced/fixed pair and dropped the package ecosystem. Now
   `parse_osv_events` walks events in order (multiple
   introduced/fixed/last_affected/limit pairs, trailing open-ended
   kept and labelled), SEMVER+ECOSYSTEM ranges and explicit version
   lists import, GIT ranges are skipped rather than compared as
   versions. Match evidence is decomposed in `assess_match` and on
   every CveMatch: package_match, ecosystem + ecosystem_match
   (matched/mismatched/unknown - a same-named package in another
   ecosystem is not affected), version_in_range (True/False/None),
   confidence separate. Name-only and unknown/unparseable versions
   produce no match; no CVE is invented.
19. **Challenge detection - REAL, fixed.** Detection was single-signal
   (cf-ray+403, or CDN+403/429/503 = challenged) and liveness passed
   only the Server header, discarding body/cookies/content-type.
   Now `classify_challenge` is multi-signal (status, edge headers,
   content-type, body signatures, challenge cookies, redirect
   patterns, CDN) returning confirmed/probable/possible/none/unknown
   with the evidence list recorded on the record. Plain CDN+403 is
   possible, never confirmed/challenged; a JSON API error behind a
   CDN is not an interstitial; a captcha widget on a 200 is possible
   and the host stays ALIVE. Only confirmed/probable make a host
   CHALLENGED; possible is attached as evidence with state still
   decided by status (distinct 2xx/3xx = ALIVE, unchanged).
   Fingerprints now keep header/cookie names, body markers and
   redirect Location (names/markers only, no values) so liveness
   classifies on the full signal set.

Existing tests updated where behaviour intentionally changed:
classify_probe evidence values, CDN-only challenge = possible, naabu
flag format, unauthenticated finding/risk fixtures now carry probe
evidence, public-page finding fixture likewise.

E2E self-test after the fix: endpoints 11, findings 8 (was 9: one
"unauthenticated" finding had rested on spec declaration while its
probe actually failed/was not 2xx - now evidence-based), secrets 3,
cve_candidates 20, pages 247, js_assets 4, api surface 7 of 11
endpoints actually probed.

Tests: `tests/test_phase2_audit.py` (36) covers every point above plus
the seeded-endpoint benchmark patterns. Full suite: **821 passed**
(baseline 785; +36 new), 0 failed.

## Phase-3 audit fix (points 12, 13, 18)

Each claim was checked against the code first. Verdicts and fixes:

12. **Missing Gemini answers padded silently - REAL (worse than
    claimed), fixed.** `_parse_answers` padded a short array with {}
    to full length, so decide's "record the missing tail" branch could
    never fire for the real client; non-object entries and
    index-mismatched answers also became {} and vanished with no
    record, and extra answers were truncated by zip. Now a validation
    layer (`ai.validate_answers`) sits between model and decision
    engine: expected vs received count, every item id (`kind:item`,
    echoed by the model) present exactly once, no duplicate/unknown
    ids, index/action/kind-field/evidence-id structure valid, all
    other fields stripped. Missing/invalid items retry once as just
    that subset (JSON-array protocol kept even at one item, inside the
    existing budget), then are recorded `pending_ai_review` skipped
    decisions that survive reload for `zer0x resume`/`reask` (report
    `coverage.pending_ai_review`, CLI warning). Unknown extra ids are
    recorded in the validation summary/event, never applied; a
    duplicated id applies neither copy. Budget/limit stops now record
    every queued item too. Offline/no-AI mode is unaffected: rule
    answers echo ids and pass the same validation, unanswerable items
    stay pending with the offline/limit reason, no retry against the
    rule. Cache schema bumped to v2 (answers echo ids); a cached answer
    that does not validate for its item is not reused.
13. **Untrusted data isolation in AI prompts - REAL, fixed.** Only
    the summary was guillemet-framed; evidence items were bare strings
    and a guillemet inside evidence could close the frame.
    `build_packet` now separates `trusted_metadata` (tool-produced
    question/host) from `untrusted_evidence`, frames the summary and
    every evidence item the same way (scrubbed, redacted, frame
    characters and controls stripped from the text so it cannot break
    out, JSON-encoded in the prompt), and gives each an id
    (`summary`, `ev0`, ...). Prompt headers state the separation;
    hand-built/legacy packets are wrapped the same way by
    `packet_for_prompt`, and the tool-remedy prompt frames stderr
    identically. `scrub_instruction` checks a normalised copy (NFKC,
    zero-width stripped) against an expanded marker list. Each applied
    decision is recorded in `state.ai_decisions` linked to its
    evidence ids (answers citing unsent evidence ids are invalid).
    Deterministic guards verified and tested with injection payloads:
    closed action sets only, authority fields (confidence/scope/state/
    host) stripped by validation, CONFIRMED only from a deterministic
    provider pattern (recorded in `validated_by`), never from the
    answer; scope and host state untouched by answers. Secret values
    remain visible in the report and are never sent to the model
    unredacted (redacted windows + long-token redaction, tested).
18. **Gemini token accounting - REAL, fixed.** Budget and report
    counted prompt tokens only, so every answer was uncharged;
    preflight and doctor/recommendation probes bypassed usage and the
    call log via direct `_post_json`. Now one unified usage row per
    call: purpose (decision/tool_remedy/preflight/probe/count_tokens),
    decision kinds, stage, model, items, input/output/total tokens
    with provider `usageMetadata` actuals kept apart from local
    estimates (`tokens_source` labels each row; report/coverage and
    call-log summary keep the totals separate, never blended).
    Budget charging is input estimate + conservative output reserve
    (the call's output cap; enum 16, remedy 256, preflight 4), so the
    budget is not understated by answers; `state.ai_tokens` is that
    charged total, which is what `reask` seeds the cap with, and
    resume merges its usage rows into the run accounting. Preflight
    is charged and recorded (countTokens recorded charged 0, free
    endpoint); doctor and model-recommendation probes go through the
    same accounting/call log. A 429 latch archives usage rows so
    pre-limit calls still count in the report. No extra model calls
    are made for accounting. Single-shot/frugal/cache behaviour and
    AI-limit resilience (429 -> deterministic completion + pending +
    resume) are preserved and tested; no time limits added.

Tests: `tests/test_phase3_audit.py` (29) covers short/duplicate/
unknown/malformed answers, subset retry, pending records surviving
reload and reask, offline mode, delimiter/scrub injection, prompt
separation, secret non-disclosure to the model, authority-field
stripping, and accounting with and without `usageMetadata`
(preflight/doctor/probe/remedy included, provider vs estimate
separated). Existing tests updated where behaviour intentionally
changed: packet structure, answer id echo in stubs, price = prompt +
output reserve, cache schema v2, single-shot client calls = preflight
+ decision. Full suite: **850 passed** (baseline 821; +29 new),
0 failed.

## Phase-4 audit fix (points 16, 20, 17) — v1.10.0

Each claim was checked against the code first. Verdicts and fixes:

16. **Nmap config not wired - REAL, fixed.** `ScanProfile.nmap_profile`
    / `nmap_extra_args` existed in state and `Environment.nmap_args`
    read them, but nothing called it: the portscan stage used
    `nmap_service_args(open_ports)` with fixed args, and config.json
    had no nmap section at all. Now one resolver
    (`toolargs.resolve_nmap_args`): config.json `nmap`
    (`profile`/`extra_args`, aliases `nmap_profile`/`nmap_extra_args`)
    over the state profile over the `safe` default; the CLI merges
    config into the state profile at startup, and the stage resolves
    per host group. Profiles actually change the command: `safe` is
    the historical default byte-identical (`-Pn --open -sV
    --version-light -T3 --max-retries 2 --host-timeout 60s
    --max-parallelism 10 -p <open ports only>`), `service` uses
    `--version-intensity 7`, `vuln_opt_in` adds `--script vuln`;
    `-O --osscan-limit` joins the non-safe profiles only when raw
    sockets are usable (unprivileged `nmap -O` refuses to run).
    Extra args are an **allowlist** (argv list, no shell - but config
    must not redirect output, run scripts, read target files, widen
    ports or add targets): version depth, timing/rate/retry tuning
    with validated values, `-n`, `-6`, `-O`, `-v`. Rejected with a
    clear named reason at config load / state entry / resolve time:
    `-oN`/`-oX`/any `-o*`, `--script*` (any path or category - vuln
    comes from the profile only), `-sC`, `-A`, `-iL`/`-iR`,
    `--exclude*`, `--resume`, `-p`/`--top-ports`/`--port-ratio`/`-F`,
    positional targets, scan types other than `-sV`, decoy/spoof/
    proxy/DNS-redirection/fragmentation/payload flags, file-path
    flags (`--stylesheet`, `--datadir`, ...), unknown flags and
    out-of-range values. Actual settings (`profile`, `extra_args`,
    source) and the actual command per host are recorded in portscan
    stage notes; each invocation is in the manifest via
    RecordingToolRunner; profile/extra_args are in the report
    (`coverage.nmap`) and export. An invalid setting reaching the
    stage is a clear note + no nmap (ports kept), never a silent
    default. Defaults unchanged when config absent (tested exact).
20. **Auto-update origin not verified - REAL, fixed.** The updater
    fetched from whatever `origin` happened to be configured.
    `updater.verify_origin` now runs **before** init/fetch/reset:
    an existing origin must normalize to
    `github.com/ziadabuhashima/zer0xsechunter` (https/http/git/ssh
    and scp-like forms, with/without `.git`, case-insensitive -
    userinfo never kept or printed) and the local branch must be
    `main`; mismatch is one clear line, nothing touched (no fetch,
    no refs, config/runs preserved - asserted). The raw configured
    URL is checked, not `remote get-url`, so insteadOf rewrites
    cannot mask the real origin. The fetched HEAD must be a
    descendant of local HEAD (merge-base --is-ancestor, proven
    before backups/state are written; `--ff-only` kept as the
    second lock). Commits before/after, origin and branch are
    recorded in `.zer0x/last-update.json` and printed. **No
    signature scheme exists** - no signed commits/tags are
    published, so none is verified or invented; trust is git
    transport authentication to github.com plus this origin check,
    documented honestly in README/updater docstring. Tests use
    local bare-repo fixtures: correct origin updates, wrong origin
    refused untouched (update and --check), ssh-form and
    https-without-.git origins accepted (fetch transport redirected
    to the fixture via GIT_CONFIG insteadOf env; the origin under
    verification is the real GitHub URL), wrong branch and diverged
    history refused.
17. **Authorization expiry - REJECTED (operator decision), not
    implemented as a gate.** See adopted/rejected table below. The
    pre-existing hard block (`PipelineRunner` raising
    `authorization expired: refusing to run`) was removed: a stale
    expiry date in an old saved state now produces an informational
    note (scope-stage/manifest note, console warning, store event,
    report `authorization.expiry_note` + markdown line, export) and
    the run proceeds. No mandatory authorization input, no
    preflight blocking, `-d`/`-s` unchanged.

### Adopted / rejected (phase 4)

| Item | Verdict | Reason |
| --- | --- | --- |
| 16 nmap profile/extra_args wiring via resolver + allowlist | Adopted | Config that silently does nothing is a lie; allowlist because output/script/input/port/target flags are not tuning |
| 20 origin + branch verification, ff-only, commit recording | Adopted | A repointed origin would silently replace the tool |
| 20 signature verification | Not adopted - nothing to verify | No signed commits/tags are published; inventing a scheme would be theatre. Documented honestly instead |
| 17 authorization expiry gate / mandatory paperwork (`--program`/`--issued`/`--scope-text`) | **Rejected by operator decision** | He explicitly removed those flags and wants simple `-d`/`-s`; scope is operator-confirmed at run start (one safety line). Only informational noting of a stale saved expiry was kept |

Existing tests updated where behaviour intentionally changed:
expired-authorization refusal -> informational/proceeds
(test_failure_paths), config-init template key set gains `nmap`
(test_cli). Version bumped 1.9.1 -> 1.10.0.

Tests: `tests/test_phase4_audit.py` (58) covers each profile
changing args, extra args applied, 32 dangerous-arg rejections,
config aliases/load rejection/template round-trip, resolver
precedence, stage argv + notes + manifest command, default command
exact, expiry proceeds + noted in manifest/report/export, origin
URL forms, correct/wrong/ssh/https origins, wrong branch and
divergence refusal with preservation. Full suite: **908 passed**
(baseline 850; +58 new), 0 failed.

## Deterministic security-checks phase — v1.11.0

Implemented the check *types* of a manual JS-bundle audit as
deterministic, read-only rules (`zer0x/checks.py`) inside the existing
crawl/JS/API stages — no new mandatory stage, checkpoint `y/s/n` and
offline (`--no-ai`) behaviour unchanged. Generic patterns/fixtures
only; no client hostnames, endpoints, findings or text were copied
into code, fixtures, README or QA. Honesty contract per check:
`confirmed` (evidence observed), `verify` (surface/signal needing
authorised server-side confirmation, never a claimed vulnerability),
`positive_control` (protection actually observed), `not_checked`
(stated, never implied clean). No credential guessing, no account
probing with real usernames, no POST auth attempts, no OTP requests,
no rate-limit burst.

Checks implemented:

1. Admin panel surface: seeded admin/login pages classified
   (status/title/login form vs redirect-to-login vs 401/403);
   admin dictionary/feature disclosure in RSC/JS payloads (feature
   labels, non-auth admin routes, permission/feature names, cluster
   threshold — auth routes alone never count). Public login page
   alone = info/positive-control context; dictionary = low/medium
   confirmed with evidence.
2. Username-enumeration surface: auth endpoints inventoried and
   highlighted; availability endpoints and distinct user-exists vs
   wrong-password strings in bundles/spec = VERIFY only. Generic
   invalid-credentials messages = positive control.
3. OTP policy signals: OTP endpoints plus length (including a
   below-6 fallback signal), resend/cooldown, attempt-limit, expiry
   and fallback indicators from JS/spec; absence = unknown/VERIFY.
4. Rate-limit signals from API probe responses already collected
   (within the existing probe budget): 429/Retry-After/X-RateLimit =
   positive control; absence = "no rate-limit signal observed"
   VERIFY, never "no rate limiting" as fact.
5. CSP/security headers extended: CSP present/absent, unsafe-inline/
   unsafe-eval/wildcard directives parsed with evidence, HSTS
   max-age, X-Content-Type-Options, frame protection via
   X-Frame-Options or CSP frame-ancestors, Referrer-Policy,
   Permissions-Policy, cookie flags (values never stored). Present
   strong headers = positive controls; weak = `weak_security_header`
   finding.
6. Source maps: `sourceMappingURL` (including inline data: maps)
   plus conventional `.map` read-only GET on discovered bundles
   only, without config credentials; exposed = confirmed with
   sources count/sample (sourcesContent never stored), 404/403 =
   positive control, 200 fallback = VERIFY.
7. Exposed files: fixed list (`/.env`, `/.env.local`,
   `/.git/config`, `/backup.zip`, `/backup.sql`, `/package.json`,
   `/composer.json`, `/web.config`), read-only GET without config
   credentials on proven-alive in-scope hosts in the crawl stage
   (checkpoint skip of crawl skips them; scope gate + rate limiter
   apply). 200 with content signature = confirmed (signature/status/
   size only, body never stored); 403/404/redirect = positive
   control; 200 without signature = VERIFY.
8. Public-by-design keys: shown in the secrets evidence table
   classified public, excluded from secret counts and findings,
   listed as a positive control.
9. Positive-controls section in the report (headers present, source
   maps/exposed files 404, rate-limit headers, auth required on
   admin/API, public keys only) with evidence, only when actually
   checked; unchecked families listed as not checked.
10. Report (English): findings grouped confirmed vs VERIFY, each
    with severity/evidence/impact/recommendation (deterministic per
    category), deterministic-checks table, auth/admin/OTP endpoints
    highlighted in the inventory (report + `zer0x inventory`),
    completeness/manifest honesty preserved, secret values visible
    by default. Checks persist in `run.db` (`security_checks` table)
    and appear in report JSON + export.

E2E fixture extended generically: admin login page with dictionary
payload, CSP with unsafe-inline, exposed source map for one bundle
(others 404), `.env` and the rest of the exposed list 404, OTP
endpoint with 4-digit fallback/resend/attempt signals,
check-username endpoint with distinct error strings, rate-limit
headers on a public API endpoint, public site key. Self-test asserts
the classification (confirmed dictionary/weak-CSP/source-map;
VERIFY enumeration/OTP; positive controls for the clean parts; no
invented exposed-file finding).

Tests: `tests/test_checks_phase.py` (24) covers header/CSP parsing,
dictionary threshold, admin page classification, enumeration/OTP/
rate-limit VERIFY-vs-positive wording, source-map and exposed-file
signatures (including body non-storage), public-key reporting,
confirmed/VERIFY grouping + not-checked honesty, store persistence,
and stage integration (crawl checks, checkpoint skip = zero probes,
JS source-map/signals). `tests/test_selftest.py` gains the E2E
classification test. Full suite: **933 passed** (baseline 908; +24 checks-phase, +1 self-test E2E), 0 failed.

## v1.12.0 — deeper AI roles, strictly bounded (2026-12-12)

Four new decision kinds inside the existing AI machinery (quotas,
cache-first, budget, pending_ai_review + reask/resume, closed
action/label sets, untrusted-data isolation). Deterministic rules
run first; AI sees only ambiguous/high-value residue. No crawl
prioritisation (operator decision). No active parameter testing.

- `js_logic_review`: ≤8 redacted snippets (≤600 chars stored,
  ≤3/file, ≤24 stored) around auth logic / dynamic request building
  / client validation / token handling, 1 planned call. Output cap
  192/item. Observations are VERIFY notes with evidence ids, never
  findings. Secret values are redacted before storage and sending.
- `api_surface_review`: ≤10 sensitive/ambiguous in-scope endpoints,
  1 planned call, closed labels (admin/auth/wallet/account surface,
  likely auth, IDOR candidate, redirect/injection). Deterministic
  path labels + probe/spec auth evidence support or demote each
  proposal; proposals never become findings or trigger probes.
- `parameter_risk`: deterministic classification first (object_id/
  idor_candidate, redirect_url, file_path, role_privilege,
  amount_price, token_secret, injection_surface); AI only for
  ambiguous names on sensitive surfaces, ≤10, merged into the same
  sent call as api_surface_review. Report/inventory/export group
  parameters by risk level/label. Analysis only — no injection,
  fuzzing, or value testing.
- `scenario_correlation`: 1 call, ≤1 host/run, ≤3 scenarios total,
  classification model. Steps may cite only evidence refs sent in
  the packet and re-verified against live state; invented refs are
  rejected/pending. Labelled hypothesis-only / not tested.

Cost bound: the new roles add at most **3 sent calls** to a default
run (JS 1 + API/parameter merged 1 + scenario 1), cache hits cost
nothing, `--frugal` skips the scenario and never inflates the new
batches, offline/no-AI completes deterministically with new items
pending for reask. Worst-case planned calls 44 -> **48** (cap 60).
Single-shot on the fixture now honestly splits into 2 decision
chunks (recorded, never truncated) instead of forcing one call.

E2E fixture (mock/stub model, self-test profile with explain on):
14 endpoints, 16 findings, 3 secrets (unchanged), 12 parameters
(5 risky), 4 JS review candidates, 14 AI observations
(js_logic + api_surface), 1 attack scenario (hypothesis), 0
pending. New-role calls exactly 3: js_logic_review (4 items, 1,605
prompt tokens, 2,373 charged), api_surface_review+parameter_risk
(12 items, 3,533 prompt, 5,389 charged), scenario_correlation
(1 item, 1,202 prompt, 1,714 charged) — 6,340 prompt / 9,476
charged tokens for the new roles. Total generate calls 7 including
preflight and the opt-in explain pass.

Tests: `tests/test_deeper_ai.py` (19) covers deterministic
parameter labels/ambiguity/context, JS candidate bounds/redaction,
quota/cost bounds, estimate/frugal behaviour, plan caps,
deterministic-settled items not asked, validation rejection of
invented labels/refs, apply support/demote/no-finding behaviour,
parameter AI classification, scenario live-ref requirement,
scenario needing two state items, and offline pending behaviour.
`tests/test_selftest.py` gains the bounded-calls E2E test.
Full suite: **953 passed** (baseline 933; +19 deeper-AI, +1
self-test E2E), 0 failed.

## v1.12.1 — clean preserves the AI cache (2026-12-12)

`zer0x clean` no longer deletes `ai-cache.json` by default (loose or
inside a run folder, in default/--all/--out modes): it holds
already-answered AI decisions and saves model calls next run. The
explicit `--cache` flag opts in to deleting it, including a cache
left alone in a run folder by a previous default clean. Legacy
ownership evidence via run.db + ai-cache.json still works without
deleting the cache. Cleaner tests: 6 passed. Full suite: **955
passed**, 0 failed.

## v1.13.0 — probe-refusal recheck + nmap primary restored (2026-12-12)

Live bug: `-d` run on a working site classified the only host
`http_error` from the single httpz probe; crawl excluded it, JS/API
zero. Root cause: an error-status httpx fingerprint was final (builtin
probe ran only for hosts httpx did not answer for), and the builtin
probe returned the first scheme's answer even when it was a 403 to the
honest probe UA. Fix: 401/403/406/429/503 fingerprints get a builtin
browser-header recheck (https+http, both schemes tried, 2xx/3xx wins;
https 404 + http 200 is alive); persistent refusal stays `http_error`
with the status code in the terminal liveness line. ALIVE definition
and crawl-only-proven-hosts unchanged. Also fixed GovernedClient
ignoring `auth=False` (never passed to `_follow`) and added
`extra_headers` plumbing (auth still stripped cross-host).

Port scanner restored to the operator's spec: nmap PRIMARY by default
(discovery + `-sV` service versions, one bounded sequential pass per
unique IP, all A/AAAA, `--top-ports 100` configurable via
`nmap.top_ports`, CDN targets 80,443 only). naabu is opt-in only
(`{"portscan": {"scanner": "naabu"}}`); builtin 15-port scan only when
nmap is missing/fails, with the failure reason (exit code/stderr)
surfaced instead of a bare "did not run". README previously claimed
nmap primary while code demoted it to fingerprinting — now true.

Tests: new `tests/test_liveness_recheck.py` (6) + 3 nmap-primary tests;
naabu-path tests opt in explicitly; phase-4 default-command tests
updated to discovery args. Full suite before final test updates: 959
passed / 7 failed (all 7 = old naabu-default expectations, since
fixed and re-run green); E2E self-test + major-fix + liveness/portscan
sets: 41 passed.


## v1.13.1 — nmap default = plain `nmap <ip>` port set (2026-12-12)

Operator's call: default discovery checks the famous top-1000 ports
like a plain `nmap <ip>`, not top-100, and `-Pn` is removed from the
default command (host discovery on). Default discovery argv:
`nmap --open -sV --version-light -T3 --max-retries 2 --host-timeout
300s --max-parallelism 10 --top-ports 1000 -oX <file> <ip>`.
`nmap.top_ports` in config.json still overrides the count, and the
coverage notes now report the configured value (previously they
read only the state profile and could misreport a config override).
CDN targets remain 80,443 only. `-Pn` remains available as an
explicit extra_arg and via the executor's AI remedy retry.

Host-timeout adequacy: 60s does not reliably cover 1000 ports at
-T3/--max-retries 2/--max-parallelism 10 against a filtered host
(retransmissions dominate), and expiry silently truncates coverage,
so discovery ceiling is 300s; fingerprinting known-open ports (and
the CDN 80,443 set) keeps 60s. Ceilings, not targets - nmap exits
when done. Executor timeout now follows the resolved --host-timeout
(last value wins, +30s margin) in both paths, so a configured longer
host-timeout is never cut short by the executor (previously fixed
180s/90s, which would have killed a 300s discovery scan).

Tests: toolargs/portscan/phase4 sets updated (default argv exact,
no -Pn, top-1000, 300s discovery vs 60s fingerprint, executor
timeout helper, config top_ports=100 override + notes); E2E
self-test re-run. Counts in the delivery report.

Akamai block recognition (same version, live root cause): the target
was Akamai-protected and blocking the tool, but liveness reported a
plain http_error. Gaps: httpx fingerprints keep only cdn_name/title/
server (provider detection ignored cdn_name and server values), and
the builtin browser-header recheck's body/cookie/header evidence was
discarded when still refusing. Fix: provider signals now include
cdn_name, server value (AkamaiGHost), akamai-*/x-akamai* headers,
ak_bmsc/bm_sz cookies and Access Denied/Reference #/
errors.edgesuite.net markers; Akamai signal + 403 + Access Denied =
confirmed challenged; recheck evidence is merged into the httpx
fingerprint; terminal summary, state reason and report hosts section
say "blocked by Akamai/WAF (challenged, confirmed)" with evidence.
Generic CDN+403 remains possible only; ALIVE definition and crawl
gate unchanged (challenged never plain-crawled). Fixture tests:
classifier variants + full liveness run (httpx cdn/title only +
Akamai recheck page) asserting challenged/summary/report wording.

Headless katana fallback (same version, operator solution): WAF/bot-
blocked hosts (Akamai/Cloudflare/any bot protection) get one bounded
katana headless attempt with the operator's exact flags `-hl
-no-sandbox` (verified against katana's documented HEADLESS set:
-hl/-headless, -nos/-no-sandbox; -no-sandbox is the root/Kali
requirement). Previously the args were `-headless` with no
-no-sandbox, depth 2, no -fs, and the executor imposed a 60s
headless timeout. Now: depth 3 like normal crawl, -fs fqdn,
concurrency 1, rate 1, page-cap ingest + row/output caps, no crawl
time limit (executor honours timeout_s=None for headless). Gate:
normal katana still proven-alive only; headless allowed for
confirmed/probable CHALLENGED, possible-WAF HTTP_ERROR with known
provider + distinct 403/429/503 (never wildcard/dead), and an alive
host whose katana rows are all block statuses (one retry, run-wide
cap 5, 1/host). Attempts/resolution recorded on the challenge
record; failure = remains blocked by <provider>/WAF in notes/console,
no builtin fallback into the WAF. `-jc` verified always on: normal,
headless, and the light fallback tier (which used to strip it);
`-jsl` remains removed (OOM). Tests: tests/test_headless_katana.py
(fake katana recording argv: challenged invocation, failure honesty,
possible-WAF gate, alive-blocked retry, normal no-headless, -jc/-jsl
args) + updated test_crawl/test_senior_review headless assertions.

Headless condition + slowness (operator, same version): headless runs
ONLY when there is a block and normal katana cannot crawl - not
default, not preventive. Challenged/possible-WAF hosts now plan as
bounded NORMAL katana first (rate/concurrency 1, depth 3, -jc,
page-cap ingest) with a headless_fallback flag; the stage retries
once with -hl -no-sandbox only when every normal row is a block
status (403/429/503) or a WAF-record host returns zero rows. Normal
success on a challenged host never invokes headless (tested).
Run-wide cap (5) and 1/host are enforced at retry time, so budget is
spent only on hosts that actually block. Headless is slower at
collecting links: no time-limit kills it (executor honours
timeout_s=None; the old 60s headless timeout is gone), live
heartbeat/progress says headless is slower and shows links preserved
so far + elapsed, and links are preserved incrementally - a runner
progress callback (subprocess -> recording -> executor -> stage)
appends exact-deduped URLs to crawl-urls-<host>.txt as katana emits
them, so an interrupted slow crawl keeps what it found. Tests:
normal-first invocation order, challenged normal-success never
headless, run-cap at retry, incremental preserve mid-run, runner
progress + no-timeout-kill on a slow process.

## v1.14.0 — redirect-final liveness, manual-katana crawl, no page budget (2026-12-12)

Live -s critique: 201 hosts, 3 alive, crawl truncated at page budget,
js_analysis/api_discovery 0; hosts answering 400/301 treated alive and
katana then failed; manual plain katana crawled fine.

Root causes: (1) httpx does not follow redirects, so a bare 301 was
ALIVE without checking the destination; builtin probe tuple discarded
final_url/chain. (2) Ingest page caps 25 shallow/150 deep (+budget
take_page charged by pre-crawl fetches) truncated kept pages at a few
hundred URLs; katana excess flags (-fs fqdn, -mrs, -retry 0,
-xhr-extraction, -p 1) diverged from working manual katana.
(3) JS bucketed by .js suffix only (content-type bundles became
pages); JS artifact count was secrets, so "0 items" hid bundles read.

Fixes: every httpx 3xx gets governed builtin recheck following
in-scope hops; HttpFingerprint final_url/final_status_code/
redirect_chain/redirect_error recorded; ALIVE = distinct final 2xx
only, 4xx/5xx incl. 400 and unresolved/external redirects =
http_error, never crawled. Katana normal args close to manual:
depth 3, -jc always, -fs rdn, rate/concurrency bounds, -timeout 10,
-ob/-or; excess flags removed; seed = final_url. Page budgets
default 0 = unlimited, chunked ingest keeps all rows (explicit
positive cap still bounds + reported). JS by suffix or javascript
content-type; JS/API/crawl stage summaries report real counts.

Tests: tests/test_redirect_liveness_crawl.py (8: 301->dead,
301->alive, 301 external, 400, httpx 301 recheck, katana args,
600-page chunk continuation, crawl JS -> js_analysis).

### v1.14 addendum — false-alive audit + external-tool command audit

Alive paths audited: httpx fingerprint acceptance, builtin probe,
browser recheck, redirect final, wildcard baseline, possible-WAF
crawl attempt, delta/discovered hosts. Found+fixed: empty-body
2xx (200/204, no title) counted ALIVE via httpx and builtin
first-scheme win; wildcard baseline skipped with <2 targets and
missed title-less generic pages. Now ALIVE = final distinct 2xx
with real content; empty 2xx = http_error with reason (still
portscanned, never crawled); https-empty + http-content = alive;
baseline runs for any target count and matches identical
size+server+content-type. Possible-WAF path unchanged and correct:
only HTTP_ERROR 403/429/503 with known-provider possible record,
bounded normal katana then headless retry, never counted alive;
generic 400/404 never gets it. Delta hosts re-enter resolve+
liveness (_apply) before any crawl.

Tool commands vs official docs (ProjectDiscovery READMEs,
assetnote/kiterunner, PentestPad/subzy, checked 2026-12-12):
- subfinder `-d <apex> -silent -json` — documented, unchanged.
- dnsx `-silent -json -a -aaaa -cname -resp -auto-wildcard -wt N
  -l <file>` — documented; removed redundant `-t 100` (default).
- httpx `-l <file> -silent -json -status-code -title -tech-detect
  -web-server -cdn -hash sha256 -favicon -cname -threads 50
  -timeout N [-rl N]` + ADDED documented `-location
  -content-length`. No `-follow-redirects` (would follow external
  redirects before scope gate; governed builtin resolves final)
  and no `-mc/-fc` (would hide 400/403 classification evidence).
- katana `-u <seed> -silent -jsonl -d 3 -fs rdn -rl 20 -c 10
  -timeout 10 -ob -or -jc` — documented standard; `-fs rdn` is
  katana's own default, `-jc` always, `-kf` off (pre-crawl ingests
  robots/sitemap; -kf fed earlier OOM), headless `-hl -no-sandbox
  -jc` only after normal katana blocked.
- nmap `--open -sV --version-light -T3 --max-retries 2
  --host-timeout <300s discovery/60s fingerprint>
  --max-parallelism 10 --top-ports 1000|-p <open> -oX <file>
  <target>`, no `-Pn` — documented, unchanged.
- naabu (opt-in only) `-silent -json -top-ports 100|-p 80,443
  -exclude-cdn -rate 1000 -c 25 -list <file>` — documented.
- kiterunner FIXED: was `kr scan <target> -w <list> -o json
  --delay Nms -q -m GET` — `-m` does not exist, kr exited
  unknown-flag every run. Now `.kite` -> `kr scan`, plain `.txt`
  -> `kr brute` (documented modes), `--force-method` only for a
  single non-GET method.
- subzy `run --targets <file> --hide_fails --concurrency 10
  --timeout 10` — documented, unchanged.
- Version probes FIXED: nmap `--version`, subzy `version`
  subcommand (was `-version` for everything = error/help text);
  ProjectDiscovery tools keep documented `-version`.
- waybackurls/gau `<host>` positional and searchsploit
  `--json <term>` — documented forms, unchanged.

Tests added: empty-200 not alive, empty-https/real-http alive,
baseline size match, official-docs command snapshot
(tests/test_redirect_liveness_crawl.py, 12 total).
Speed: removing page caps exposed sequential re-fetch of every
crawled page (JS harvest + form read) at 2 rps/host - the live
97s js / 36s api, and a fixture pipeline test >13min. Fixes:
JS harvest is fallback-only per host (seed+seeded when katana
already delivered JS; full harvest only when katana gave none),
form pages fetched in parallel (10 workers, deterministic apply,
every page still read), governed rps_per_host 2 -> 10 (katana
already crawls same host at 20; adaptive 429/503 backoff kept).
Fixture double-run test: >780s -> 86s.

## v1.15.0 — no crawl truncation, parallel hosts, fast JS (2026-12-13)

Live pepper.com run: 201 hosts, 17 alive, crawl 20 hosts / 5103
items in 968s, jenkins crawl truncated at 18,055 URLs (output cap),
js_analysis past 1012s and still running. User: crawl stopped at
~5k though more exists; JS delay very long.

Root causes: (1) KATANA_MAX_OUTPUT_BYTES=64MB killed katana stdout
at ~18k JSONL rows; row cap 100k behind it. (2) Hosts crawled one
katana at a time. (3) JS stage serial: every bundle fetch, then
every source-map fetch, then analysis, one request at a time, plus
serial harvest page fetches; identical vendor bundles re-scanned
per host; no progress counts, so it looked hung.

Fixes: runner max_output_bytes=0 = explicitly uncapped (streamed
to disk, stream-parsed line by line, raw emptied after parse);
katana row/byte caps 0. Normal katana for up to 4 hosts in
parallel (per-host -rl/-c unchanged, headless sequential, ingest
sequential in plan order; runner call indexing locked). JS:
lookahead prefetch window (10 parallel bundle fetches, source map
submitted when its bundle lands, bounded bodies in memory),
harvest pages fetched in parallel chunks with exact-URL dedup,
analysis cached by sha256+filename and re-attributed per
host/file, live progress + heartbeat counts (fetched/analysed).

Timing proof (synthetic, 5000 crawl URLs, 200 bundles = 20 unique
bodies duplicated across hosts, 20ms/fetch, 420 fetches):
before 16.40s, after 1.36s, identical counts (200 bundles read,
200 endpoints). Tests: tests/test_perf_v115.py (4: uncapped runner
vs capped, katana caps off, 4-host parallel crawl uncapped with
peak>=3, JS parallel fetch peak>=5 + content dedup per-host
endpoints + progress counts).
