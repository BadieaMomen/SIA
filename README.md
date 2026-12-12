# SIA — منصة الذكاء والتقييم الأمني (Security Intelligence & Assessment)

> **الفكرة باختصار:**  
> **SIA** منصة محلية متكاملة لإدارة وتنفيذ وتحليل التقييمات الأمنية **المصرح بها فقط**. تجمع بين بوابة أمان صارمة (`PolicyEngine`)، وحفظ الأدلة الخام ببصمة `SHA-256`، وتطبيع المخرجات، وقواعد تحليل حتمية قابلة للتفسير، مع واجهة ويب عربية (`React + TypeScript`) وقاعدة بيانات `PostgreSQL`.

> [!IMPORTANT]
> SIA مخصص حصراً للأصول التي تملكها أو تملك تفويضاً مكتوباً لاختبارها. السياسة الافتراضية هي المنع (`DENY`)، ولا يُنفذ أي استغلال أو هجمات DoS أو Brute-Force، ولا يُسمح للذكاء الاصطناعي بتشغيل أوامر Shell حرة.

---

## 1. كيف يعمل النظام بتسلسل واضح؟ (دورة التقييم الكاملة)

```mermaid
flowchart TD
    E["1. Engagement & Scope<br/>تعريف التقييم، مرجع التفويض، Allowlist، والاستثناءات"] --> P{"2. PolicyEngine<br/>هل الهدف مصرح به؟ وهل الفحص مسموح؟"}
    P -- "مرفوض" --> R["رفض المهمة وتسجيل السبب في Audit Log"]
    P -- "مسموح" --> O["3. ScanOrchestrator<br/>تشغيل الأدوات المعتمدة في الخلفية"]
    O --> T["4. ToolRegistry<br/>DNS / CT / TLS / HTTP / Web Posture / Safe Nmap"]
    T --> EV["5. EvidenceStore + SHA-256<br/>حفظ المخرج الخام على القرص + Metadata في PostgreSQL"]
    EV --> N["6. NormalizationPipeline<br/>تحويل JSON / XML / CSV إلى Observations موحدة"]
    N --> RE["7. RuleEngine<br/>تطبيق قواعد حتمية لإنتاج Findings مرتبطة بالدليل"]
    RE --> UI["8. Web UI + Reports<br/>مراجعة النتائج، التحقق من البصمة، وتصدير HTML/JSON/CSV"]
```

---

## 2. الفرق الجوهري بين المفاهيم الأساسية في SIA

- **`Task` / `ToolExecution`**: نية تنفيذ أداة معينة على هدف محدد، تمر أولاً عبر `PolicyEngine` (لا تُشغّل أي أداة غير مسجلة).
- **`Evidence` (الدليل الخام)**: المخرج الأصلي من الأداة كما هو على القرص مع بصمة `SHA-256` للتحقق من عدم التلاعب به.
- **`Observation` (الملاحظة التقنية)**: حقيقة مستخلصة ومطبّعة من الدليل (مثلاً: منفذ مفتوح أو ترويسة HTTP) **بدون حكم أمني**.
- **`Finding` (النتيجة الأمنية)**: تقييم مبني على قاعدة حتمية ومرتبط إجبارياً بـ `evidence_ids`، مع فصل **الخطورة (`Severity`)** عن **الثقة (`Confidence`)** و**حالة التحقق (`Validation Status`)**.

---

## 3. هيكلة المشروع

المشروع الموحد يقع داخل مجلد [`SIA/`](SIA/) ومرتب بوضوح حسب الدور:

```text
SIA/
├── backend/                  # نواة Python + FastAPI + SQLAlchemy 2 + Alembic
│   ├── src/sia/
│   │   ├── api/              # واجهات REST API (FastAPI)
│   │   ├── models/           # عقود Pydantic (Task, Evidence, Observation, Finding)
│   │   ├── database/         # نماذج SQLAlchemy ORM واتصال PostgreSQL
│   │   ├── safety/           # PolicyEngine, ScopeValidator, Exclusions, Resolved-IP check
│   │   ├── tools/            # BaseTool, ToolRegistry, وأدوات الفحص المستقلة
│   │   ├── pipeline/         # NormalizationPipeline (JSON / XML / CSV)
│   │   ├── intelligence/     # RuleEngine (تحليل حتمي قابل للتفسير)
│   │   ├── execution/        # ScanProfiles و ScanOrchestrator (Background Worker)
│   │   ├── reporting/        # تصدير التقارير (HTML عربي RTL / JSON / CSV)
│   │   ├── storage/          # EvidenceStore (حفظ الخام + SHA-256)
│   │   └── observability/    # JSON Logger مع إخفاء الأسرار (Secret Redaction)
│   ├── migrations/           # هجرات Alembic لقاعدة البيانات
│   └── tests/                # اختبارات الوحدة والتكامل (Unit + E2E API Tests)
├── frontend/                 # واجهة React + TypeScript + Vite (عربية RTL)
├── docs/                     # المواصفات، تدقيق الحالة، الحدود المعروفة، وخريطة الدمج
├── infra/                    # Dockerfile لحاوية kali-nmap وسكربتات Nmap المقيدة بالـ Allowlist
├── compose.yaml              # ربط حاوية PostgreSQL الحالية (aegis-postgres)
├── .env.example              # نموذج متغيرات البيئة المحلية (بدون أسرار)
└── README.md                 # دليل التشغيل السريع داخل SIA
```

---

## 4. ملفات الفحص المتوفرة (Scan Profiles)

| المعرف | الوصف | مستوى الأثر |
| :--- | :--- | :--- |
| **`passive-recon`** | استطلاع DNS (`A/AAAA/NS/MX/TXT`) + النطاقات الفرعية من `crt.sh` دون لمس خادم الهدف. | `PASSIVE_EXTERNAL` |
| **`tls-posture`** | فحص شهادة SSL/TLS ونسخة البروتوكول والأسماء البديلة (`SANs`). | `ACTIVE_LOW_IMPACT` |
| **`web-baseline`** | فحص DNS + TLS + ترويسات الأمان (`HSTS`, `CSP`, `XFO`) + `CORS` + الكوكيز + مسارات تكوينية محددة. | `ACTIVE_LOW_IMPACT` |
| **`safe_tcp_baseline`** | فحص منافذ TCP محددة عبر حاوية `kali-nmap:latest` المعزولة (يتطلب تفعيل `allow_active_scans`). | `ACTIVE` |

---

## 5. متطلبات التشغيل والأوامر (PowerShell)

### المتطلبات
- **Python 3.11+**، **Node.js 20+**، و**Docker Desktop**.

### 1) قاعدة البيانات (`PostgreSQL`) وتطبيق الهجرات
```powershell
cd SIA
docker compose -p aegis-security-assessment -f compose.yaml up -d db
cd backend
python -m alembic upgrade head
```

### 2) تشغيل Backend API (`http://127.0.0.1:8000`)
```powershell
cd SIA\backend
$env:PYTHONPATH = "src"
python -m uvicorn sia.api.app:app --host 127.0.0.1 --port 8000
```

### 3) تشغيل Frontend (`http://127.0.0.1:5173`)
```powershell
cd SIA\frontend
npm install
npm run dev
```

### 4) تشغيل الاختبارات
```powershell
cd SIA\backend
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

---

## 6. الحالة الحالية وما هو قادم

- **مكتمل ويعمل الآن:** Backend FastAPI + PostgreSQL (`Alembic`) + 6 أدوات + 4 Scan Profiles + Normalization + RuleEngine + واجهة عربية RTL كاملة (Dashboard, Engagements/Scope, Assets, New Scan, Scan Monitor, Findings, Evidence Viewer with SHA-256 Verify, Reports HTML/JSON/CSV, Learn/Explain, Global Search).
- **مؤجل لما بعد MVP:** ربط نموذج ذكاء محلي (`OllamaProvider`) بجانب القواعد الحتمية، وصلاحيات المستخدمين المتعددة (`RBAC`)، وتكاملات `OWASP ZAP` / `Trivy` / `Semgrep`. راجع [`SIA/docs/KNOWN_LIMITATIONS.md`](SIA/docs/KNOWN_LIMITATIONS.md) للتفاصيل.
