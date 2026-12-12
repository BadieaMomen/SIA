# خريطة دمج ونقل الملفات (`FILE_MERGE_MAP.md`)

| الملف / المكون | الموقع السابق | الموقع / الحالة الحالية | القرار والسبب |
|---|---|---|---|
| `Dockerfile` | `test/Dockerfile` | نُسخ إلى `SIA/docker/nmap/Dockerfile` | توحيد بنية Docker داخل جذر SIA؛ بقي الأصل في `test/` كنسخة احتياطية. |
| `nmap.ps1`, `nmap.bat` | `test/nmap.*` | نُقلت/حُدثت في `SIA/scripts/nmap.*` | تحديث `nmap.ps1` ليفرض Allowlist (`SIA_ALLOWED_TARGETS`) بدلاً من Blocklist فقط. |
| `compose.yaml` | `Aegis-Security-Assessment/compose.yaml` | نُسخ وعدّل إلى `SIA/compose.yaml` | تثبيت `name: aegis-security-assessment` وربط `aegis_postgres_data` كـ `external: true`. |
| `.env` | `Aegis-Security-Assessment/.env` | نُسخ محلياً إلى `SIA/.env` | إعادة استخدام نفس بيانات اتصال PostgreSQL بدون طباعتها أو رفعها لـ Git. |
| `SIA_PROJECT_SPEC_V2.md` | `test/SIA_PROJECT_SPEC_V2.md` | نُسخ إلى `SIA/docs/SIA_PROJECT_SPEC_V2.md` | تجميع الوثائق داخل `SIA/docs/`. |
| `current-state-audit.md` | `test/docs/implementation/` | نُسخ إلى `SIA/docs/implementation/` | توثيق مرحلة التدقيق داخل جذر SIA. |
| `run_roknnethal_check.py` | `SIA/run_roknnethal_check.py` | حُدّث في مكانه | استبدال الهدف الثابت بـ `os.environ.get("SIA_DEMO_TARGET", "example.com")` للأمان. |
| وحدات `src/sia/*` | `SIA/src/sia/*` | محفوظة وموسّعة | الحفاظ الكامل على `domain.py`, `policy.py`, `evidence_store.py`, `BaseTool`, `ToolRegistry`, `normalizer.py`, `rules.py`. |
