# SIA — منصة الذكاء والتقييم الأمني (Security Intelligence & Assessment)

منصة محلية متكاملة لإدارة وتنفيذ وتحليل التقييمات الأمنية المصرح بها، مبنية بهيكلة واضحة تشبه المشاريع الاحترافية:

```text
SIA/
├── backend/              # FastAPI, SQLAlchemy 2, Alembic, محرك SIA والأدوات والاختبارات
├── frontend/             # React + TypeScript + Vite (واجهة عربية RTL)
├── docs/                 # التوثيق، المواصفات، وتقارير الحالة
├── infra/                # Dockerfile الخاص بـ Nmap وسكربتات التشغيل
├── evidence/             # الأدلة الخام المحلية (مستثناة من Git)
├── reports/              # التقارير المصدرة (مستثناة من Git)
├── compose.yaml          # ربط حاوية PostgreSQL الحالية (aegis-postgres)
├── .env / .env.example   # إعدادات البيئة المحلية
└── README.md
```

---

## 1. أوامر التشغيل (PowerShell)

### أ) قاعدة البيانات (`aegis-postgres` الحالية)
```powershell
cd C:\Users\P52\Desktop\works\test\SIA
docker compose -p aegis-security-assessment -f compose.yaml ps
# عند الحاجة لتشغيلها:
docker compose -p aegis-security-assessment -f compose.yaml up -d db
# تطبيق الهجرات:
cd C:\Users\P52\Desktop\works\test\SIA\backend
python -m alembic upgrade head
```

### ب) تشغيل Backend API (`127.0.0.1:8000`)
```powershell
cd C:\Users\P52\Desktop\works\test\SIA\backend
$env:PYTHONPATH = "src"
python -m uvicorn sia.api.app:app --host 127.0.0.1 --port 8000
```

### ج) تشغيل Frontend (`127.0.0.1:5173`)
```powershell
cd C:\Users\P52\Desktop\works\test\SIA\frontend
npm run dev
```

---

## 2. تشغيل الاختبارات

```powershell
cd C:\Users\P52\Desktop\works\test\SIA\backend
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```
