# حالة التنفيذ — SIA MVP (`IMPLEMENTATION_STATUS.md`)

**تاريخ التحديث:** 2026-12-13  
**جذر المشروع الموحد:** `C:\Users\P52\Desktop\works\test\SIA\`

## 1. ما اكتمل ويعمل فعلياً (Completed & Verified)

- **توحيد المشروع والحماية**:
  - توحيد `.gitignore`, `.env.example`, `.env` (محلي)، `compose.yaml` (باسم المشروع `aegis-security-assessment` والـ Volume الحالي `aegis_postgres_data`).
  - أخذ نسخة احتياطية قبل الترحيل (`aegis_postgres_backup.sql`).
  - نقل ملفات Nmap إلى `docker/nmap/Dockerfile` و`scripts/nmap.ps1` (محدث لـ Allowlist) و`scripts/nmap.bat`.
- **قاعدة البيانات والترحيل**:
  - `SQLAlchemy 2` + `Alembic` + `psycopg[binary]`.
  - تطبيق الهجرة `0001_initial_sia_schema` على PostgreSQL (`aegis-postgres` على `127.0.0.1:55432`) دون حذف أي بيانات.
- **النواة والأدوات والسياسات**:
  - تصحيح تصنيف `TlsCertificateTool` و`HttpHeadersTool` إلى `ImpactLevel.LOW_IMPACT`.
  - توسيع `PolicyEngine` لدعم `scope_exclusions`, `authorization_expires_at`, و`validate_resolved_ip()` لمنع SSRF.
  - توسيع `TaskStatus` مع التوافق الكامل للخلف.
  - إضافة `NmapTool` (`nmap_safe_tcp`) المقيد بوسائط ثابتة عبر `kali-nmap:latest`.
- **Backend API & Orchestrator & Reporting**:
  - FastAPI على `127.0.0.1:8000` (Engagements, Scopes, Exclusions, Assets, Profiles, Scans, Cancel, Findings, Remediation, Retests, Evidence Verify, Search, Reports JSON/CSV/HTML).
  - `ScanOrchestrator` لتشغيل الفحوص في الخلفية وحفظ الأدلة الخام والـ Metadata.
- **الواجهة الأمامية (`frontend/`)**:
  - React + TypeScript + Vite عربية RTL تضم: Dashboard, Engagements/Scope, Assets, New Scan, Scan Monitor, Findings, Evidence Viewer, Reports, Learn/Explain, Global Search.
- **الاختبارات**:
  - 22 Unit Tests + 1 Integration/E2E Test (`test_api_and_e2e.py`) عبر FastAPI TestClient.

## 2. ما هو مؤجل لما بعد MVP (Postponed with Reason)

- **LLM / Ollama / MCP**: مؤجل حسب الخطة لاستقرار القواعد الحتمية أولاً، مع بقاء حدود `intelligence/` جاهزة لإضافة `LLMProvider` لاحقاً.
- **تعدد المستخدمين والصلاحيات (RBAC / Login)**: مؤجل لما بعد النسخة المحلية الأولى (التطبيق مقيد حالياً على `127.0.0.1`).
- **OWASP ZAP / Trivy / Semgrep / PDF Export**: مؤجلة للمرحلة 7 لتفادي تعقيد الاعتماديات في MVP؛ التقارير متاحة الآن بصيغ `HTML`, `JSON`, `CSV`.
