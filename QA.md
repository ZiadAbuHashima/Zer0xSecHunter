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
