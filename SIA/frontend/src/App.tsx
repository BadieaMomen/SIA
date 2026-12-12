import { useEffect, useState } from "react";
import { apiFetch, Engagement, ScanProfile } from "./api";

type PageKey =
  | "dashboard"
  | "engagements"
  | "assets"
  | "new-scan"
  | "scans"
  | "findings"
  | "evidence"
  | "reports"
  | "learn";

export default function App() {
  const [page, setPage] = useState<PageKey>("dashboard");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Global data
  const [dashboard, setDashboard] = useState<any>(null);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [selectedEng, setSelectedEng] = useState<Engagement | null>(null);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [tools, setTools] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const [selectedScan, setSelectedScan] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<any>(null);
  const [evidences, setEvidences] = useState<any[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<any>(null);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [reportPreview, setReportPreview] = useState<any>(null);

  // Global search
  const [searchQ, setSearchQ] = useState("");
  const [searchRes, setSearchRes] = useState<any>(null);

  // Forms
  const [engForm, setEngForm] = useState({
    name: "",
    client_name: "",
    authorization_ref: "",
    allow_active_scans: false,
  });
  const [scopeForm, setScopeForm] = useState({ target_type: "domain", value: "" });
  const [exclForm, setExclForm] = useState({ target_type: "domain", value: "", reason: "" });
  const [scanForm, setScanForm] = useState({ engagement_id: "", profile_id: "passive-recon", target: "" });
  const [assetFilter, setAssetFilter] = useState("");
  const [findingSev, setFindingSev] = useState("");
  const [findingQ, setFindingQ] = useState("");
  const [remNote, setRemNote] = useState("");

  async function refreshAll() {
    setLoading(true);
    setError(null);
    try {
      const [d, engs, profs, tls, asts, scs, fnds, evs] = await Promise.all([
        apiFetch<any>("/api/dashboard"),
        apiFetch<Engagement[]>("/api/engagements"),
        apiFetch<ScanProfile[]>("/api/profiles"),
        apiFetch<any[]>("/api/tools"),
        apiFetch<any[]>("/api/assets"),
        apiFetch<any[]>("/api/scans"),
        apiFetch<any[]>("/api/findings"),
        apiFetch<any[]>("/api/evidence"),
      ]);
      setDashboard(d);
      setEngagements(engs);
      setProfiles(profs);
      setTools(tls);
      setAssets(asts);
      setScans(scs);
      setFindings(fnds);
      setEvidences(evs);
      if (engs.length > 0 && !scanForm.engagement_id) {
        setScanForm((prev) => ({ ...prev, engagement_id: engs[0].id }));
      }
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshAll();
  }, []);

  // Poll active scan monitor every 2.5s when viewing scans
  useEffect(() => {
    if (page !== "scans" && !selectedScan) return;
    const timer = setInterval(async () => {
      try {
        const scs = await apiFetch<any[]>("/api/scans");
        setScans(scs);
        if (selectedScan) {
          const det = await apiFetch<any>(`/api/scans/${selectedScan.id}`);
          setSelectedScan(det);
        }
      } catch {
        // ignore transient polling error
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [page, selectedScan?.id]);

  async function handleGlobalSearch() {
    if (!searchQ.trim()) return;
    try {
      const res = await apiFetch<any>(`/api/search?q=${encodeURIComponent(searchQ.trim())}`);
      setSearchRes(res);
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function handleCreateEngagement(e: React.FormEvent) {
    e.preventDefault();
    try {
      const created = await apiFetch<Engagement>("/api/engagements", {
        method: "POST",
        body: JSON.stringify(engForm),
      });
      setEngForm({ name: "", client_name: "", authorization_ref: "", allow_active_scans: false });
      await refreshAll();
      const full = await apiFetch<Engagement>(`/api/engagements/${created.id}`);
      setSelectedEng(full);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function loadEngagementDetails(id: string) {
    const full = await apiFetch<Engagement>(`/api/engagements/${id}`);
    setSelectedEng(full);
  }

  async function handleAddScope(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedEng) return;
    try {
      await apiFetch(`/api/engagements/${selectedEng.id}/scopes`, {
        method: "POST",
        body: JSON.stringify(scopeForm),
      });
      setScopeForm({ target_type: "domain", value: "" });
      await loadEngagementDetails(selectedEng.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleAddExclusion(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedEng) return;
    try {
      await apiFetch(`/api/engagements/${selectedEng.id}/exclusions`, {
        method: "POST",
        body: JSON.stringify(exclForm),
      });
      setExclForm({ target_type: "domain", value: "", reason: "" });
      await loadEngagementDetails(selectedEng.id);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleStartScan(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<any>("/api/scans", {
        method: "POST",
        body: JSON.stringify(scanForm),
      });
      await refreshAll();
      const det = await apiFetch<any>(`/api/scans/${res.id}`);
      setSelectedScan(det);
      setPage("scans");
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleCancelScan(scanId: string) {
    await apiFetch(`/api/scans/${scanId}/cancel`, { method: "POST" });
    const det = await apiFetch<any>(`/api/scans/${scanId}`);
    setSelectedScan(det);
    await refreshAll();
  }

  async function openFindingDetails(id: string) {
    const det = await apiFetch<any>(`/api/findings/${id}`);
    setSelectedFinding(det);
  }

  async function updateFindingStatus(id: string, status: string, validation_status?: string) {
    await apiFetch(`/api/findings/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status, validation_status, reason: "Updated from Web UI" }),
    });
    await openFindingDetails(id);
    await refreshAll();
  }

  async function addRemediationNote(id: string) {
    if (!remNote.trim()) return;
    await apiFetch(`/api/findings/${id}/remediation`, {
      method: "POST",
      body: JSON.stringify({ note: remNote }),
    });
    setRemNote("");
    await openFindingDetails(id);
  }

  async function openEvidence(id: string) {
    setVerifyMsg(null);
    const det = await apiFetch<any>(`/api/evidence/${id}`);
    setSelectedEvidence(det);
  }

  async function verifyEvidence(id: string) {
    const res = await apiFetch<any>(`/api/evidence/${id}/verify`, { method: "POST" });
    setVerifyMsg(
      res.integrity_valid
        ? `سليم — SHA-256 مطابق (${res.sha256_hash})`
        : "تحذير: البصمة غير مطابقة أو الملف مفقود!"
    );
  }

  const activeProfile = profiles.find((p) => p.id === scanForm.profile_id);

  const navItems: Array<{ key: PageKey; label: string }> = [
    { key: "dashboard", label: "لوحة التحكم (Dashboard)" },
    { key: "engagements", label: "التقييمات والنطاق (Engagements)" },
    { key: "assets", label: "الأصول (Assets)" },
    { key: "new-scan", label: "فحص جديد (New Scan)" },
    { key: "scans", label: "مراقبة الفحوص (Scans)" },
    { key: "findings", label: "النتائج الأمنية (Findings)" },
    { key: "evidence", label: "الأدلة الخام (Evidence)" },
    { key: "reports", label: "التقارير (Reports)" },
    { key: "learn", label: "دليل الاختبارات (Learn)" },
  ];

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">SIA — التقييم الأمني</div>
        {navItems.map((item) => (
          <button
            key={item.key}
            className={`nav-btn ${page === item.key ? "active" : ""}`}
            onClick={() => setPage(item.key)}
          >
            {item.label}
          </button>
        ))}
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <strong>منصة SIA المحلية</strong>{" "}
            <span className="muted">(التوقيت المخزن: UTC — الفحص المصرح به فقط)</span>
          </div>
          <div className="search-box">
            <input
              placeholder="بحث شامل (أصل، نتيجة، فحص)..."
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
            />
            <button className="btn" onClick={handleGlobalSearch}>
              بحث
            </button>
            <button className="btn btn-secondary" onClick={refreshAll}>
              تحديث
            </button>
          </div>
        </div>

        {error && (
          <div className="card" style={{ borderColor: "var(--danger)", color: "var(--danger)" }}>
            <strong>تنبيه:</strong> {error}
          </div>
        )}
        {loading && <p className="muted">جاري التحميل...</p>}

        {searchRes && (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <strong>نتائج البحث عن: {searchQ}</strong>
              <button className="btn btn-secondary" onClick={() => setSearchRes(null)}>
                إغلاق
              </button>
            </div>
            <p className="muted">
              الأصول: {searchRes.assets.length} | النتائج: {searchRes.findings.length} | الفحوص:{" "}
              {searchRes.scans.length}
            </p>
          </div>
        )}

        {/* 1. DASHBOARD */}
        {page === "dashboard" && dashboard && (
          <>
            <div className="cards">
              <div className="card">
                <div className="muted">التقييمات (Engagements)</div>
                <div className="stat-value">{dashboard.counts.engagements}</div>
              </div>
              <div className="card">
                <div className="muted">الأصول (Assets)</div>
                <div className="stat-value">{dashboard.counts.assets}</div>
              </div>
              <div className="card">
                <div className="muted">حملات الفحص (Scans)</div>
                <div className="stat-value">{dashboard.counts.scan_runs}</div>
              </div>
              <div className="card">
                <div className="muted">النتائج (Findings)</div>
                <div className="stat-value">{dashboard.counts.findings}</div>
              </div>
              <div className="card">
                <div className="muted">الأدلة (Evidence)</div>
                <div className="stat-value">{dashboard.counts.evidence}</div>
              </div>
            </div>

            <div className="card">
              <h3>النتائج حسب الخطورة</h3>
              <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap" }}>
                {Object.entries(dashboard.findings_by_severity).map(([sev, count]) => (
                  <span key={sev} className={`badge badge-${sev}`}>
                    {sev.toUpperCase()}: {String(count)}
                  </span>
                ))}
              </div>
            </div>

            <div className="card">
              <h3>آخر عمليات الفحص</h3>
              {dashboard.recent_runs.length === 0 ? (
                <p className="muted">لا توجد فحوص بعد. أنشئ Engagement ثم ابدأ أول فحص.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>الهدف</th>
                      <th>Profile</th>
                      <th>الحالة</th>
                      <th>التقدم</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dashboard.recent_runs.map((r: any) => (
                      <tr key={r.id}>
                        <td>{r.target}</td>
                        <td>{r.profile_id}</td>
                        <td>
                          <span className="badge">{r.status}</span>
                        </td>
                        <td>{r.progress}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}

        {/* 2. ENGAGEMENTS & SCOPE */}
        {page === "engagements" && (
          <>
            <div className="card">
              <h3>إنشاء تقييم جديد (New Engagement)</h3>
              <form onSubmit={handleCreateEngagement}>
                <div className="form-grid">
                  <input
                    required
                    placeholder="اسم التقييم (مثل: تقييم مختبر محلي)"
                    value={engForm.name}
                    onChange={(e) => setEngForm({ ...engForm, name: e.target.value })}
                  />
                  <input
                    required
                    placeholder="الجهة / المشروع"
                    value={engForm.client_name}
                    onChange={(e) => setEngForm({ ...engForm, client_name: e.target.value })}
                  />
                  <input
                    required
                    placeholder="مرجع التفويض (مثل: AUTH-2026-01)"
                    value={engForm.authorization_ref}
                    onChange={(e) => setEngForm({ ...engForm, authorization_ref: e.target.value })}
                  />
                  <label style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
                    <input
                      type="checkbox"
                      checked={engForm.allow_active_scans}
                      onChange={(e) =>
                        setEngForm({ ...engForm, allow_active_scans: e.target.checked })
                      }
                    />
                    السماح بالفحص النشط (Active Scans)
                  </label>
                </div>
                <button className="btn" type="submit">
                  إنشاء التقييم
                </button>
              </form>
            </div>

            <div className="card">
              <h3>قائمة التقييمات</h3>
              <table>
                <thead>
                  <tr>
                    <th>الاسم</th>
                    <th>الجهة</th>
                    <th>مرجع التفويض</th>
                    <th>Active</th>
                    <th>إجراء</th>
                  </tr>
                </thead>
                <tbody>
                  {engagements.map((e) => (
                    <tr key={e.id}>
                      <td>{e.name}</td>
                      <td>{e.client_name}</td>
                      <td>{e.authorization_ref}</td>
                      <td>{e.allow_active_scans ? "مسموح" : "مقيد"}</td>
                      <td>
                        <button className="btn" onClick={() => loadEngagementDetails(e.id)}>
                          إدارة النطاق
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedEng && (
              <div className="card">
                <h3>نطاق التقييم: {selectedEng.name}</h3>
                <div className="form-grid">
                  <form onSubmit={handleAddScope}>
                    <h4>إضافة هدف مسموح (Allowlist)</h4>
                    <select
                      value={scopeForm.target_type}
                      onChange={(e) => setScopeForm({ ...scopeForm, target_type: e.target.value })}
                    >
                      <option value="domain">Domain</option>
                      <option value="ip">IP</option>
                      <option value="cidr">CIDR</option>
                      <option value="url">URL</option>
                    </select>{" "}
                    <input
                      required
                      placeholder="example.com"
                      value={scopeForm.value}
                      onChange={(e) => setScopeForm({ ...scopeForm, value: e.target.value })}
                    />{" "}
                    <button className="btn" type="submit">
                      إضافة للنطاق
                    </button>
                    <ul>
                      {selectedEng.scopes?.map((s) => (
                        <li key={s.id}>
                          [{s.target_type}] {s.value}
                        </li>
                      ))}
                    </ul>
                  </form>

                  <form onSubmit={handleAddExclusion}>
                    <h4>إضافة استثناء (Exclusion)</h4>
                    <select
                      value={exclForm.target_type}
                      onChange={(e) => setExclForm({ ...exclForm, target_type: e.target.value })}
                    >
                      <option value="domain">Domain</option>
                      <option value="ip">IP</option>
                    </select>{" "}
                    <input
                      required
                      placeholder="admin.example.com"
                      value={exclForm.value}
                      onChange={(e) => setExclForm({ ...exclForm, value: e.target.value })}
                    />{" "}
                    <button className="btn btn-danger" type="submit">
                      استثناء
                    </button>
                    <ul>
                      {selectedEng.exclusions?.map((x) => (
                        <li key={x.id}>
                          [{x.target_type}] {x.value}
                        </li>
                      ))}
                    </ul>
                  </form>
                </div>
              </div>
            )}
          </>
        )}

        {/* 3. ASSETS */}
        {page === "assets" && (
          <div className="card">
            <h3>سجل الأصول (Asset Inventory)</h3>
            <input
              placeholder="تصفية حسب الاسم..."
              value={assetFilter}
              onChange={(e) => setAssetFilter(e.target.value)}
              style={{ marginBottom: "0.75rem" }}
            />
            <table>
              <thead>
                <tr>
                  <th>الأصل</th>
                  <th>النوع</th>
                  <th>المصدر</th>
                  <th>ضمن النطاق المصرح؟</th>
                </tr>
              </thead>
              <tbody>
                {assets
                  .filter((a) => a.value.toLowerCase().includes(assetFilter.toLowerCase()))
                  .map((a) => (
                    <tr key={a.id}>
                      <td>{a.value}</td>
                      <td>{a.asset_type}</td>
                      <td>{a.discovery_source}</td>
                      <td>
                        <span className={`badge ${a.in_scope ? "badge-ok" : "badge-medium"}`}>
                          {a.in_scope ? "مصرح به" : "مكتشف خارج النطاق"}
                        </span>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 4. NEW SCAN */}
        {page === "new-scan" && (
          <div className="card">
            <h3>تشغيل فحص جديد (New Scan Run)</h3>
            <form onSubmit={handleStartScan}>
              <div className="form-grid">
                <select
                  required
                  value={scanForm.engagement_id}
                  onChange={(e) => setScanForm({ ...scanForm, engagement_id: e.target.value })}
                >
                  <option value="">اختر التقييم (Engagement)...</option>
                  {engagements.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.name}
                    </option>
                  ))}
                </select>
                <select
                  value={scanForm.profile_id}
                  onChange={(e) => setScanForm({ ...scanForm, profile_id: e.target.value })}
                >
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name_ar} ({p.impact_classification})
                    </option>
                  ))}
                </select>
                <input
                  required
                  placeholder="الهدف المصرح به (مثل example.com)"
                  value={scanForm.target}
                  onChange={(e) => setScanForm({ ...scanForm, target: e.target.value })}
                />
              </div>
              {activeProfile && (
                <div className="card" style={{ background: "#f8fafc" }}>
                  <strong>ماذا سيفعل هذا الفحص؟</strong>
                  <p>{activeProfile.what_it_does_ar}</p>
                  <p className="muted">
                    <strong>ما لا يغطيه:</strong> {activeProfile.what_it_does_not_cover_ar}
                  </p>
                </div>
              )}
              <button className="btn" type="submit">
                بدء الفحص الآمن
              </button>
            </form>
          </div>
        )}

        {/* 5. SCAN MONITOR */}
        {page === "scans" && (
          <>
            <div className="card">
              <h3>مراقبة الفحوص (Scan Monitor)</h3>
              <table>
                <thead>
                  <tr>
                    <th>الهدف</th>
                    <th>Profile</th>
                    <th>الحالة</th>
                    <th>التقدم</th>
                    <th>الملخص</th>
                    <th>إجراءات</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td>{s.target}</td>
                      <td>{s.profile_id}</td>
                      <td>
                        <span className="badge">{s.status}</span>
                      </td>
                      <td>{s.progress}%</td>
                      <td className="muted">{s.summary || "-"}</td>
                      <td>
                        <button
                          className="btn"
                          onClick={async () => setSelectedScan(await apiFetch(`/api/scans/${s.id}`))}
                        >
                          التفاصيل
                        </button>{" "}
                        {(s.status === "running" || s.status === "queued") && (
                          <button className="btn btn-danger" onClick={() => handleCancelScan(s.id)}>
                            إلغاء
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedScan && (
              <div className="card">
                <h3>تفاصيل الحملة: {selectedScan.target}</h3>
                <p className="muted">
                  الحالة: {selectedScan.status} | التقدم: {selectedScan.progress}%
                </p>
                <table>
                  <thead>
                    <tr>
                      <th>الأداة</th>
                      <th>الحالة</th>
                      <th>سبب السياسة</th>
                      <th>المدة (ms)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selectedScan.executions?.map((ex: any) => (
                      <tr key={ex.id}>
                        <td>{ex.tool_name}</td>
                        <td>{ex.status}</td>
                        <td className="muted">{ex.policy_reason}</td>
                        <td>{ex.duration_ms ?? "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {/* 6 & 7. FINDINGS & DETAILS */}
        {page === "findings" && (
          <>
            <div className="card">
              <h3>النتائج الأمنية (Findings)</h3>
              <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.75rem" }}>
                <input
                  placeholder="بحث في العناوين..."
                  value={findingQ}
                  onChange={(e) => setFindingQ(e.target.value)}
                />
                <select value={findingSev} onChange={(e) => setFindingSev(e.target.value)}>
                  <option value="">كل مستويات الخطورة</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </div>
              <table>
                <thead>
                  <tr>
                    <th>الخطورة</th>
                    <th>العنوان</th>
                    <th>الثقة</th>
                    <th>التحقق</th>
                    <th>الحالة</th>
                    <th>إجراء</th>
                  </tr>
                </thead>
                <tbody>
                  {findings
                    .filter(
                      (f) =>
                        (!findingSev || f.severity === findingSev) &&
                        f.title.toLowerCase().includes(findingQ.toLowerCase())
                    )
                    .map((f) => (
                      <tr key={f.id}>
                        <td>
                          <span className={`badge badge-${f.severity}`}>
                            {f.severity.toUpperCase()}
                          </span>
                        </td>
                        <td>{f.title}</td>
                        <td>{Math.round(f.confidence * 100)}%</td>
                        <td>{f.validation_status}</td>
                        <td>{f.status}</td>
                        <td>
                          <button className="btn" onClick={() => openFindingDetails(f.id)}>
                            مراجعة
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>

            {selectedFinding && (
              <div className="card">
                <h3>{selectedFinding.title}</h3>
                <p>{selectedFinding.description}</p>
                <p className="muted">
                  المصدر: {selectedFinding.reasoning_source} | القاعدة: {selectedFinding.rule_id} |
                  الأدلة: {selectedFinding.evidence_ids.join(", ")}
                </p>
                <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.75rem" }}>
                  <button
                    className="btn"
                    onClick={() => updateFindingStatus(selectedFinding.id, "in_progress", "confirmed")}
                  >
                    تأكيد وبدء المعالجة
                  </button>
                  <button
                    className="btn btn-secondary"
                    onClick={() =>
                      updateFindingStatus(selectedFinding.id, "closed", "false_positive")
                    }
                  >
                    إنذار كاذب (False Positive)
                  </button>
                </div>
                <div style={{ display: "flex", gap: "0.5rem" }}>
                  <input
                    style={{ flex: 1 }}
                    placeholder="أضف ملاحظة إصلاح (Remediation Note)..."
                    value={remNote}
                    onChange={(e) => setRemNote(e.target.value)}
                  />
                  <button className="btn" onClick={() => addRemediationNote(selectedFinding.id)}>
                    حفظ الملاحظة
                  </button>
                </div>
              </div>
            )}
          </>
        )}

        {/* 8. EVIDENCE VIEWER */}
        {page === "evidence" && (
          <>
            <div className="card">
              <h3>مستعرض الأدلة الخام (Evidence Explorer)</h3>
              <table>
                <thead>
                  <tr>
                    <th>المعرف</th>
                    <th>الأداة</th>
                    <th>الهدف</th>
                    <th>الصيغة</th>
                    <th>SHA-256</th>
                    <th>إجراء</th>
                  </tr>
                </thead>
                <tbody>
                  {evidences.map((ev) => (
                    <tr key={ev.id}>
                      <td>{ev.id}</td>
                      <td>{ev.source_tool}</td>
                      <td>{ev.target}</td>
                      <td>{ev.raw_format}</td>
                      <td className="muted">{ev.sha256_hash.slice(0, 16)}...</td>
                      <td>
                        <button className="btn" onClick={() => openEvidence(ev.id)}>
                          فتح الدليل
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedEvidence && (
              <div className="card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <h3>الدليل: {selectedEvidence.id}</h3>
                  <button className="btn" onClick={() => verifyEvidence(selectedEvidence.id)}>
                    التحقق من السلامة (Verify SHA-256)
                  </button>
                </div>
                {verifyMsg && (
                  <p>
                    <span className="badge badge-ok">{verifyMsg}</span>
                  </p>
                )}
                <pre>{selectedEvidence.content}</pre>
              </div>
            )}
          </>
        )}

        {/* 9. REPORTS */}
        {page === "reports" && (
          <div className="card">
            <h3>تصدير التقارير (Reports)</h3>
            {engagements.length === 0 ? (
              <p className="muted">لا توجد تقييمات لتصدير تقاريرها.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>التقييم</th>
                    <th>تصدير</th>
                  </tr>
                </thead>
                <tbody>
                  {engagements.map((e) => (
                    <tr key={e.id}>
                      <td>{e.name}</td>
                      <td style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                        <button
                          className="btn"
                          onClick={async () => {
                            try {
                              setReportPreview(
                                await apiFetch(`/api/engagements/${e.id}/report?format=json`)
                              );
                            } catch (err: any) {
                              setError(err.message);
                            }
                          }}
                        >
                          معاينة التقرير هنا
                        </button>
                        <a
                          className="btn btn-secondary"
                          href={`/api/engagements/${e.id}/report?format=html`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          فتح HTML
                        </a>
                        <a
                          className="btn btn-secondary"
                          href={`/api/engagements/${e.id}/report?format=json`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          JSON
                        </a>
                        <a
                          className="btn btn-secondary"
                          href={`/api/engagements/${e.id}/report?format=csv`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          CSV
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {reportPreview && (
              <div className="card" style={{ marginTop: "1rem", background: "#f8fafc" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <h4>معاينة تقرير: {reportPreview.engagement?.name}</h4>
                  <button className="btn btn-secondary" onClick={() => setReportPreview(null)}>
                    إغلاق المعاينة
                  </button>
                </div>
                <p>
                  <strong>الأدوات المنفذة:</strong>{" "}
                  {reportPreview.coverage?.executed_tools?.join(", ") || "لا يوجد"}
                </p>
                <p className="muted">
                  <strong>الأدوات غير المنفذة:</strong>{" "}
                  {reportPreview.coverage?.not_executed_tools?.join(", ") || "لا يوجد"}
                </p>
                <p className="muted">{reportPreview.coverage?.limitations_note}</p>
                <p>
                  <strong>عدد النتائج:</strong> {reportPreview.findings?.length ?? 0} |{" "}
                  <strong>عدد الأدلة:</strong> {reportPreview.evidence?.length ?? 0}
                </p>
              </div>
            )}
          </div>
        )}

        {/* 10. LEARN / TEST EXPLANATION */}
        {page === "learn" && (
          <>
            <div className="card">
              <h3>دليل ملفات الفحص (Scan Profiles)</h3>
              {profiles.map((p) => (
                <div key={p.id} className="card" style={{ background: "#f8fafc" }}>
                  <h4>
                    {p.name_ar} — <span className="badge">{p.impact_classification}</span>
                  </h4>
                  <p>
                    <strong>ما هو؟</strong> {p.what_it_does_ar}
                  </p>
                  <p>
                    <strong>لماذا نستخدمه؟</strong> {p.why_we_use_it_ar}
                  </p>
                  <p>
                    <strong>ما الذي يثبته؟</strong> {p.what_it_proves_ar}
                  </p>
                  <p className="muted">
                    <strong>الحدود (ما لا يغطيه):</strong> {p.what_it_does_not_cover_ar}
                  </p>
                </div>
              ))}
            </div>
            <div className="card">
              <h3>الأدوات المسجلة في ToolRegistry ({tools.length})</h3>
              <ul>
                {tools.map((t) => (
                  <li key={t.name}>
                    <strong>{t.name}</strong> ({t.impact_level}) — {t.description}
                  </li>
                ))}
              </ul>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
