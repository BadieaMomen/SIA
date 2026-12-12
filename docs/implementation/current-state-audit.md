# Current State Audit — SIA (المرحلة 0)

**تاريخ التدقيق:** 2026-12-13  
**المرجع:** `SIA_PROJECT_SPEC_V2.md`  
**الحالة:** تدقيق المرحلة 0 فقط — لم تُجرَ أي تعديلات وظيفية على الكود أو قاعدة البيانات أو Docker.

---

## 1. شجرة المستودع الحالية (بدون مجلدات الكاش و`.git`)

```text
c:\Users\P52\Desktop\works\test\
├── .gitignore                        # يستثني scans/, evidence/, *.log, __pycache__/, .venv/
├── README.md                         # التوثيق العربي/الرسومي الحالي للمشروع
├── Dockerfile                        # صورة Kali Linux + nmap + ncat (kali-nmap:latest)
├── nmap.ps1                          # غلاف PowerShell لتشغيل kali-nmap مع حظر الشبكات المحلية
├── nmap.bat                          # اختصار Windows لتشغيل nmap.ps1
├── scans/                            # مخرجات Nmap اليدوية (git-ignored)
├── SIA_PROJECT_SPEC_V2.md            # وثيقة المواصفات والتوسعة V2
├── ANTIGRAVITY_START_PROMPT.md       # رسالة البدء للمرحلة 0
└── SIA/                              # حزمة Python الأساسية (Modular Monolith)
    ├── Agents.md                     # تعليمات الهندسة والتعلم
    ├── security.md                   # القواعد الأمنية الإلزامية
    ├── add-tools/SKILLs.md           # دليل إضافة أداة جديدة
    ├── PROJECT_HANDOFF.md            # ملخص تسليم معماري
    ├── pyproject.toml                # تبعيات المشروع: pydantic>=2.0,<3.0 (Python >=3.11)
    ├── run_roknnethal_check.py       # سكربت تشغيل خطي تجريبي (Demo/Runner)
    ├── evidence/                     # مخرجات الأدلة المحلية والتقرير (git-ignored)
    ├── src/sia/
    │   ├── __init__.py
    │   ├── models/domain.py          # Task, Evidence, Observation, Finding + Enums
    │   ├── observability/logger.py   # JsonFormatter + redact_secrets
    │   ├── safety/policy.py          # PolicyConfig, ScopeValidator, PolicyEngine
    │   ├── storage/evidence_store.py # EvidenceStore (ملفات + SHA-256)
    │   ├── tools/
    │   │   ├── base.py               # BaseTool + RawToolOutput
    │   │   ├── registry.py           # ToolRegistry
    │   │   ├── dns_lookup.py         # DnsLookupTool
    │   │   ├── subdomain_ct.py       # SubdomainCtTool (crt.sh)
    │   │   ├── tls_cert.py           # TlsCertificateTool
    │   │   ├── http_headers.py       # HttpHeadersTool
    │   │   └── web_posture.py        # WebPostureTool
    │   ├── pipeline/normalizer.py    # NormalizationPipeline (JSON / XML / CSV)
    │   └── intelligence/rules.py     # RuleEngine (قواعد حتمية بدون LLM)
    └── tests/unit/                   # 6 ملفات اختبار (20 اختبار وحدة)
```

---

## 2. ما هو موجود فعلياً وما يعمل مقابل ما لم يكتمل

### أ) ما هو موجود ويعمل فعلياً (Verified)
- **Domain Contracts (`SIA/src/sia/models/domain.py`)**: عقود `Task`, `Evidence`, `Observation`, `Finding` محمية بـ Pydantic (`Evidence` مجمد في الذاكرة بـ `frozen=True`، و`Finding` يفرض وجود `evidence_ids`).
- **Observability (`SIA/src/sia/observability/logger.py`)**: مسجل JSON منظم مع إخفاء تلقائي للأسرار (`api_key`, `token`, `password`, `Bearer`).
- **Safety Gate (`SIA/src/sia/safety/policy.py`)**: `PolicyConfig`, `ScopeValidator`, `PolicyEngine` تفرض Allowlist صريحة للنطاقات والـ IPs/CIDR، وتمنع `ACTIVE` افتراضياً، وتفرض `max_steps`.
- **Evidence Store (`SIA/src/sia/storage/evidence_store.py`)**: حفظ الملفات الخام على القرص مع بصمة `SHA-256` ودالة `verify_integrity()`.
- **Tools & Registry (`SIA/src/sia/tools/`)**: `BaseTool`, `ToolRegistry` و5 أدوات مستقلة (`dns_lookup`, `subdomain_ct`, `tls_cert`, `http_headers`, `web_posture`).
- **Normalization & Rules (`pipeline/normalizer.py`, `intelligence/rules.py`)**: تحويل `JSON/XML/CSV` إلى `Observation`، وقواعد حتمية لترويسات HTTP، TLS، SPF، المسارات الحساسة، CORS، الكوكيز، ومنافذ قواعد البيانات.

### ب) ما لم يكتمل بعد (مطلوب في V2)
- لا توجد قاعدة بيانات أو ORM (`SQLAlchemy` / `Alembic`) أو ربط مع PostgreSQL.
- لا توجد كيانات `Engagement`, `Authorization`, `Scope Exclusions`, `Assets`, `ScanProfile`, `ScanRun`, `Remediation`, `Retest`, `Users/Roles`, `AuditEvents`.
- لا يوجد Backend API (`FastAPI`) ولا واجهة ويب (`frontend/` React + TypeScript + Vite).
- لا يوجد تکامل `NmapTool` في `ToolRegistry` (رغم جاهزية حاوية `kali-nmap:latest`).
- لا يوجد `Scan Orchestrator / Worker` لدعم `QUEUED`, `CANCEL_REQUESTED`, `CANCELLED` أو التقارير (`HTML/CSV/PDF`).
- لا يوجد `compose.yaml` أو `.env.example` في مستودع SIA.

---

## 3. نتائج الاختبارات الحالية (تم التحقق فعلياً)

تم تشغيل الأمر:
```powershell
$env:PYTHONPATH = "c:\Users\P52\Desktop\works\test\SIA\src"
python -m unittest discover -s c:\Users\P52\Desktop\works\test\SIA\tests\unit -v
```
- **النتيجة:** **`Ran 20 tests in 0.019s` — `OK` (نجحت جميع الـ 20 اختباراً بدون أخطاء أو تخطي).**
- التوزيع: `test_models.py` (5)، `test_logger.py` (2)، `test_policy.py` (4)، `test_storage_and_tools.py` (2)، `test_pipeline_and_tools.py` (4)، `test_rules.py` (3).

---

## 4. فحص أدوات Nmap الحالية (دون تعديل)

- **`Dockerfile`**: يبني صورة من `kalilinux/kali-rolling` تثبت `nmap` و`ncat` وتضبط `WORKDIR /scans` و`ENTRYPOINT ["nmap"]`. الصورة مبنية محلياً باسم `kali-nmap:latest` (`ID: 5b6dfcee8fbc`, الحجم `238MB`).
- **`nmap.ps1` و`nmap.bat`**: غلاف PowerShell يرفض الأهداف المحلية/الخاصة (`localhost`, `127.x`, `10.x`, `172.16-31.x`, `192.168.x`, `::1`)، ثم يشغّل:
  `docker run --rm -v "${scansDir}:/scans" kali-nmap:latest @NmapArgs`.
- **الملاحظة الأمنية:** `nmap.ps1` يستخدم **Blocklist** (منع المحلي فقط)، بينما SIA V2 يتطلب **Allowlist** عبر `PolicyEngine` + وسائط ثابتة من `ScanProfile` وعدم كشف Docker socket للـ API أو Frontend.

---

## 5. حالة حاوية PostgreSQL والـ Volume (دون أي تعديل)

تم الفحص عبر `docker ps -a`, `docker inspect`, `docker volume ls`, `docker volume inspect`:
- **الحاوية:** `aegis-postgres` (`d17b784931e1`) — الصورة `postgres:17-alpine` — الحالة `Up 21 hours (healthy)`.
- **المنفذ:** `127.0.0.1:55432->5432/tcp` (مربوط بالـ localhost فقط).
- **Compose Project Label:** `aegis-security-assessment`
- **Compose Service Label:** `db`
- **الملف الأصلي المرجعي:** `C:\Users\P52\Documents\Aegis-Security-Assessment\compose.yaml` (يعتمد على `.env` للمتغيرات `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_PORT`).
- **الـ Volume:** `aegis_postgres_data` مُركّب على `/var/lib/postgresql/data` (اسم المفتاح المنطقي في Compose هو `aegis_pgdata` واسمه الفعلي `aegis_postgres_data`).

---

## 6. نقاط التعارض والمخاطر المكتشفة

1. **تعارض تصنيف `ImpactLevel` للأدوات (مهم جداً):**
   - `TlsCertificateTool` و`HttpHeadersTool` مصنفان حالياً كـ `ImpactLevel.PASSIVE` في الكود، بينما وثيقة V2 (القسم 3 و8) تنص على أن الاتصال المباشر بالخادم لقراءة TLS أو HTTP Headers يجب أن يُصنف كـ `ACTIVE_LOW_IMPACT` (أو `LOW_IMPACT`) وليس `PASSIVE` (يُحتفظ بـ `PASSIVE` لـ `SubdomainCtTool` و`DnsLookupTool` فقط).
2. **تعارض اسم مشروع Compose:**
   - تشغيل `docker compose up` من مجلد `test/` بدون تحديد `-p aegis-security-assessment` أو `COMPOSE_PROJECT_NAME=aegis-security-assessment` سيُنشئ مشروعاً باسم `test` وقد يتعارض مع حاوية `aegis-postgres` أو يحجبها.
3. **تنبيه `.gitignore` و`.env`:**
   - `.gitignore` الحالي لا يستثني `.env` و`.env.*` و`reports/` و`frontend/node_modules/` صراحةً — يجب إضافتها قبل إنشاء أي `.env` محلي.
4. **تنبيه ملف الاختبار التجريبي (`SIA/run_roknnethal_check.py`):**
   - يحتوي على اسم نطاق حقيقي في الكود الثابت؛ في المراحل القادمة يجب استبدال أي Demo أو Test fixture بنطاقات اختبارية/محلية آمنة أو متغيرات بيئة، مع الإبقاء على الملف الحالي دون حذف حتى استبداله بـ CLI/Workflow رسمي.
5. **اختلاف المسار الجذري في `pyproject.toml`:**
   - الكود موجود داخل `SIA/src/sia/` بينما `compose.yaml` و`Dockerfile` في الجذر `test/`. يجب مراعاة ذلك عند إعداد `PYTHONPATH` و`alembic.ini` و`compose.yaml`.
6. **تعدد حالات `TaskStatus`:**
   - `TaskStatus` الحالي يضم 6 حالات (`proposed`, `approved`, `rejected`, `running`, `completed`, `failed`)، بينما V2 يتطلب حالات إضافية (`PENDING`, `VALIDATING_SCOPE`, `QUEUED`, `PARTIAL`, `CANCEL_REQUESTED`, `CANCELLED`). يجب توسيعها بتوافق يحفظ الاختبارات الحالية.

---

## 7. خريطة الربط بين الكود الحالي ومتطلبات V2

| مكون V2 | الموجود حالياً في SIA | الفجوة / التطوير المطلوب |
|---|---|---|
| Domain Models & Lifecycle | `SIA/src/sia/models/domain.py` | إضافة كيانات `Engagement`, `Authorization`, `Asset`, `ScanRun`, وحالات `Finding` (`validation_status`, `status`) مع إبقاء العقود الحالية متوافقة. |
| Safety & Scope | `SIA/src/sia/safety/policy.py` | دعم `scope_exclusions`، والتحقق من حالة `Engagement` وفترة التفويض، وتصحيح تصنيف `TlsCertificateTool` و`HttpHeadersTool`. |
| Tools & Nmap | `SIA/src/sia/tools/*` + `Dockerfile` | إبقاء الأدوات الـ 5 الحالية وإضافة `NmapTool` Adapter منضبط عبر Scan Profile (بدون Shell حر وبدون كشف Docker socket للـ API). |
| Storage & DB | `SIA/src/sia/storage/evidence_store.py` | ربط metadata الأدلة بـ PostgreSQL (`aegis-postgres`) عبر SQLAlchemy + Alembic مع إبقاء الملفات الخام على القرص. |
| Pipeline & Rules | `normalizer.py` + `rules.py` | إضافة `rule_id`, `rule_version`، وربط الملاحظات بالأصول (`Asset`) وإزالة التكرار. |
| API & Frontend & Reporting | غير موجود بعد | إضافة FastAPI (`src/sia/api/`), React+TS (`frontend/`), وتوليد تقارير HTML/JSON/CSV. |
