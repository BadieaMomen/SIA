# SIA (Security Intelligence Agent) — Project Handoff & Architecture Summary

## 1. الغرض والهدف من المشروع
**SIA** هو نظام وكيل أمني ذكي (Modular Monolith بلغة Python) مخصص لـ **جمع المعلومات الأمنية المصرح بها، حفظ الأدلة، وتحليل نقاط الضعف** بشكل تعليمي ومنهجي قابل للتوسع.

**الأهداف الجوهرية:**
- فصل **استدلال الذكاء الاصطناعي** عن **تنفيذ الأدوات** (يُمنع توليد أوامر Shell حرة).
- تمرير كل مهمة عبر **بوابة سياسات إلزامية (`PolicyEngine`)** تفرض Allowlist صريحة.
- حفظ المخرجات الخام كأدلة غير قابلة للتعديل (`Evidence`) مع بصمة `SHA-256`.
- ربط كل نتيجة أمنية (`Finding`) بملاحظات تقنية مطبّعة (`Observation`) وأدلة أصلية (`Finding -> Observation -> Evidence -> Task`).
- الجمع بين **قواعد حتمية (`RuleEngine`)** و**نموذج محلي (`LLMProvider` مستقبلاً)** لتقليل الهلوسة ومنع الإنذارات الكاذبة.

---

## 2. شجرة الملفات الحالية والغرض من كل مكون

```text
.
├── .gitignore                        # استثناء scans/ و evidence/ وملفات كاش بايثون
├── Dockerfile                        # حاوية Kali Linux + Nmap المعزولة (تُستخدم لاحقاً في NmapTool)
├── nmap.ps1 / nmap.bat               # غلاف يدوي لتشغيل حاوية Nmap
└── SIA/
    ├── Agents.md                     # دستور المشروع ومنهجية التطوير المرحلية
    ├── security.md                   # القواعد الأمنية الإلزامية
    ├── add-tools/SKILLs.md           # خطوات إضافة أي أداة جديدة
    ├── pyproject.toml                # إعدادات الحزمة (Python >=3.11, pydantic>=2.0)
    ├── src/sia/
    │   ├── models/domain.py          # عقود البيانات: Task, Evidence, Observation, Finding
    │   ├── observability/logger.py   # مسجل JSON منظم مع إخفاء تلقائي للأسرار (Secret Redaction)
    │   ├── safety/policy.py          # PolicyConfig, ScopeValidator, PolicyEngine
    │   ├── storage/evidence_store.py # حفظ الأدلة الخام على القرص + التحقق من SHA-256
    │   ├── tools/
    │   │   ├── base.py               # BaseTool (واجهة مجردة) + RawToolOutput
    │   │   ├── registry.py           # ToolRegistry (السجل المركزي للأدوات وSchemas)
    │   │   ├── dns_lookup.py         # DnsLookupTool (A/AAAA, NS, MX, TXT)
    │   │   ├── subdomain_ct.py       # SubdomainCtTool (استطلاع سلبي عبر crt.sh)
    │   │   ├── tls_cert.py           # TlsCertificateTool (الشهادة، نسخة TLS، SANs)
    │   │   ├── http_headers.py       # HttpHeadersTool (رمز الحالة وترويسات HTTP)
    │   │   └── web_posture.py        # WebPostureTool (مسارات حساسة، CORS، Set-Cookie)
    │   ├── pipeline/normalizer.py    # NormalizationPipeline (تحويل JSON / XML / CSV إلى Observation)
    │   └── intelligence/rules.py     # RuleEngine (تحليل حتمي لقواعد OWASP/TLS/DNS/CORS/DB)
    ├── tests/unit/                   # 20 اختبار وحدة (models, logger, policy, storage, tools, rules)
    └── (runner script)               # سكربت تشغيل خطي يختبر التدفق الكامل على example.com
```

---

## 3. طريقة العمل الحالية (شجرة العمليات)

```mermaid
flowchart LR
    T["1. Task<br/>(target: example.com)"] --> P{"2. PolicyEngine<br/>Allowlist + Limits"}
    P -- "Rejected" --> R["توقف + تسجيل السبب"]
    P -- "Approved" --> EX["3. ToolRegistry -> Tool.execute()"]
    EX --> EV["4. EvidenceStore<br/>(حفظ خام + SHA-256)"]
    EV --> N["5. NormalizationPipeline<br/>(JSON/XML/CSV -> Observation)"]
    N --> RE["6. RuleEngine<br/>(Observation -> Finding بدليل)"]
```

---

## 4. ما هو متوفر حالياً مقابل ما هو ناقص

### المتوفر والجاهز (Tested — 20/20 Unit Tests Pass)
1. **عقود البيانات الصارمة (`models/`)**: منع وجود `Finding` بدون `evidence_ids`، وتجميد `Evidence` (`frozen=True`).
2. **بوابة الأمان (`safety/`)**: التحقق الصارم من النطاقات والـ IPs/CIDR، ومنع الفحص الـ `active` افتراضياً، وحد `max_steps`.
3. **مخزن الأدلة (`storage/`)**: حفظ غير قابل للتعديل مع `verify_integrity()`.
4. **5 أدوات جمع معلومات مستقلة + السجل المركزي (`tools/`)**: تغطي DNS، Subdomains (CT)، TLS، HTTP Headers، وWeb Posture (مع تجنب الإنذارات الكاذبة في صفحات SPA).
5. **خط التطبيع (`pipeline/`)**: يدعم `JSON` و`XML` (مخرجات Nmap) و`CSV`.
6. **محرك القواعد الحتمي (`intelligence/rules.py`)**: يرصد غياب ترويسات الأمان، TLS الضعيف، غياب SPF، تسريب المسارات الحساسة، CORS، الكوكيز، ومنافذ قواعد البيانات المكشوفة.
7. **التسجيل المنظم (`observability/`)**: JSON logger مع إخفاء التوكنات والمفاتيح.

### الناقص والمخطط له لاحقاً (Not Implemented Yet)
1. **`NmapTool` (`tools/`)**: تغليف حاوية Docker (`kali-nmap:latest`) كأداة `ACTIVE` لإنتاج XML يقرؤه `NormalizationPipeline`.
2. **`LLMProvider` + `OllamaProvider` (`intelligence/`)**: واجهة مستقلة لربط نموذج محلي (من Ollama/Hugging Face) يعمل بجانب `RuleEngine` مع ضبط الثقة.
3. **`AgentLoop` (`core/`)**: تحويل التشغيل من سكربت خطي ثابت إلى حلقة وكيل ديناميكية (`Planner -> PolicyEngine -> Executor -> Evaluator`).
4. **`ReportingAdapter` (`adapters/`)**: محول لتصدير النتائج إلى نظام تقارير خارجي.
5. **إضافات تشغيلية**: `cli.py` رسمي، تحميل السياسة من `config/policy.yaml`، و`RateLimiter` مركزي.

---

## 5. قيود معمارية يجب الحفاظ عليها عند التعديل
- لا يُسمح للـ LLM بتنفيذ أوامر Shell حرة أو تعديل `PolicyEngine`.
- لا يُرفع أي `Finding` بدون `evidence_ids` حقيقية.
- لا يُفسَّر رقم إصدار قديم وحده كدليل قاطع على ثغرة قابلة للاستغلال.
- استخدام `example.com` فقط كهدف مثال في التوثيق والاختبارات العامة.
