import React, { useState, useEffect, useRef } from "react";
import {
  ShieldAlert,
  Search,
  Globe,
  Lock,
  ArrowRight,
  TrendingDown,
  Info,
  ExternalLink,
  RefreshCw,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  Server,
  Layers,
  ChevronRight,
  Sparkles,
  BookOpen,
  Filter,
  Package,
  ShieldCheck,
  Upload,
  FileSpreadsheet,
  Download,
  Mail,
  Send,
  Play,
  X
} from "lucide-react";
import {
  Cvss31Metrics,
  Cvss40Metrics,
  parseCvss31Vector,
  parseCvss40Vector,
  synthesizeCvss40From31,
  rescoreCvss31ForExposure,
  rescoreCvss40ForExposure
} from "../utils/cvssEngine";

interface ResolvedCveResponse {
  success: boolean;
  error?: string;
  cve_id: string;
  title?: string;
  description?: string;
  vuln_status?: string;
  is_nvd_assessed?: boolean;
  resolution_source?: string;
  attempted_sources?: string[];
  published_date?: string;
  cvss_v31?: {
    version: "3.1";
    vectorString: string;
    baseScore: number;
    baseSeverity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    sourceType: "NVD Primary" | "CNA Secondary" | "CVE.org (Primary CNA)" | "Synthesized";
    sourceName?: string;
  } | null;
  cvss_v40?: {
    version: "4.0";
    vectorString: string;
    baseScore: number;
    baseSeverity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    sourceType: "NVD Primary" | "CNA Secondary" | "CVE.org (Primary CNA)" | "Synthesized";
    sourceName?: string;
  } | null;
  affected_products?: Array<{
    vendor: string;
    product: string;
    ranges: Array<{
      affected_version: string;
      fixed_in: string | null;
      sources: Array<"NVD" | "CNA" | "CISA" | "OSV">;
    }>;
    sources: Array<"NVD" | "CNA" | "CISA" | "OSV">;
    listed_by: string;
  }>;
  affected_sources_status?: {
    nvd: { checked: boolean; reachable: boolean; count: number };
    cna: { checked: boolean; reachable: boolean; count: number };
    cisa: { checked: boolean; reachable: boolean; count: number };
    osv: { checked: boolean; reachable: boolean; count: number };
  };
}

interface ParsedExcelCveRow {
  row_index: number;
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  hostname: string;
  exposure: "Internet" | "Intranet" | "";
  owner_email: string;
  notes: string;
}

interface BatchAnalysedCveRow {
  row_index: number;
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  hostname: string;
  exposure: "Internet" | "Intranet";
  owner_email: string;
  notes: string;
  success: boolean;
  error: string | null;
  title: string;
  description: string;
  vuln_status: string;
  is_nvd_assessed: boolean;
  resolution_source: string;
  source_scores?: {
    nvd?: { v31?: number; v40?: number };
    cna?: { v31?: number; v40?: number };
    adp?: { v31?: number; v40?: number };
    osv?: { v31?: number; v40?: number };
  };
  affected_sources_status?: {
    nvd: { checked: boolean; reachable: boolean; count: number };
    cna: { checked: boolean; reachable: boolean; count: number };
    cisa: { checked: boolean; reachable: boolean; count: number };
    osv: { checked: boolean; reachable: boolean; count: number };
  } | null;
  affected_products?: ResolvedCveResponse["affected_products"];
  affected_summary: string;
  cvss31: Cvss31Metrics | null;
  cvss40: Cvss40Metrics | null;
}

interface BatchAnalysisSummary {
  total_rows: number;
  unique_cves: number;
  analysed_count: number;
  unreachable_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  exposure_reduced_count: number;
  generated_at: string;
}

export default function CvssVectorAnalyserTab() {
  const [cveInput, setCveInput] = useState<string>("CVE-2024-3094");
  const [exposure, setExposure] = useState<"Internet" | "Intranet">("Intranet");
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Resolved CVE Details
  const [cveDetails, setCveDetails] = useState<ResolvedCveResponse | null>(null);

  // Calculated CVSS 3.1 & 4.0 States
  const [baseCvss31, setBaseCvss31] = useState<Cvss31Metrics | null>(null);
  const [rescoredCvss31, setRescoredCvss31] = useState<Cvss31Metrics | null>(null);

  const [baseCvss40, setBaseCvss40] = useState<Cvss40Metrics | null>(null);
  const [rescoredCvss40, setRescoredCvss40] = useState<Cvss40Metrics | null>(null);

  // Batch Excel CVE Analyser States
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [uploadingExcel, setUploadingExcel] = useState<boolean>(false);
  const [uploadMeta, setUploadMeta] = useState<{
    file_name: string;
    sheet_name: string;
    total_raw_rows: number;
    parsed_count: number;
    skipped_rows: number;
    detected_columns: string[];
  } | null>(null);
  const [parsedRows, setParsedRows] = useState<ParsedExcelCveRow[]>([]);
  const [batchExposure, setBatchExposure] = useState<"Internet" | "Intranet">("Intranet");
  const [batchAnalysing, setBatchAnalysing] = useState<boolean>(false);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [batchResults, setBatchResults] = useState<BatchAnalysedCveRow[]>([]);
  const [batchSummary, setBatchSummary] = useState<BatchAnalysisSummary | null>(null);

  // Post-Analyse Email Trigger States
  const [autoTriggerEmail, setAutoTriggerEmail] = useState<boolean>(false);
  const [emailRecipients, setEmailRecipients] = useState<string>("");
  const [includeExcelRowEmails, setIncludeExcelRowEmails] = useState<boolean>(true);
  const [emailSubject, setEmailSubject] = useState<string>("");
  const [attachCsvToEmail, setAttachCsvToEmail] = useState<boolean>(true);
  const [sendingEmail, setSendingEmail] = useState<boolean>(false);
  const [emailStatus, setEmailStatus] = useState<{
    type: "success" | "error";
    message: string;
    smtpMissing?: boolean;
  } | null>(null);

  // Fetch CVE live vectors on load or on user submit
  const fetchCveVectors = async (targetId: string) => {
    let clean = targetId.trim().toUpperCase();
    if (!clean) return;
    if (/^\d{4}-\d+$/.test(clean)) clean = `CVE-${clean}`;

    setLoading(true);
    setError(null);
    setBaseCvss31(null);
    setBaseCvss40(null);
    setRescoredCvss31(null);
    setRescoredCvss40(null);

    try {
      const res = await fetch(`/api/v1/cvss/resolve?cve_id=${encodeURIComponent(clean)}`);
      if (!res.ok) {
        throw new Error(`Failed to fetch CVE data: HTTP ${res.status}`);
      }
      const data: ResolvedCveResponse = await res.json();
      setCveDetails(data);

      if (data.error || !data.cvss_v31) {
        setError(data.error || `Could not resolve live CVSS vector for ${clean} from NVD or CVE.org.`);
        return;
      }

      // Process CVSS 3.1
      if (data.cvss_v31 && data.cvss_v31.vectorString) {
        const parsed31 = parseCvss31Vector(data.cvss_v31.vectorString);
        const full31: Cvss31Metrics = {
          ...parsed31,
          sourceType: data.cvss_v31.sourceType,
          sourceName: data.cvss_v31.sourceName
        };
        setBaseCvss31(full31);

        // Process CVSS 4.0: use live 4.0 if present, else synthesize from 3.1
        if (data.cvss_v40 && data.cvss_v40.vectorString) {
          const parsed40 = parseCvss40Vector(data.cvss_v40.vectorString);
          const full40: Cvss40Metrics = {
            ...parsed40,
            sourceType: data.cvss_v40.sourceType,
            sourceName: data.cvss_v40.sourceName
          };
          setBaseCvss40(full40);
        } else {
          const synth40 = synthesizeCvss40From31(full31);
          setBaseCvss40(synth40);
        }
      }
    } catch (err: any) {
      setError(err.message || "Failed to resolve CVE from NVD and CVE.org");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCveVectors(cveInput);
    // Load configured SMTP default recipient for batch email trigger
    fetch("/api/v1/smtp/settings")
      .then(r => (r.ok ? r.json() : null))
      .then(cfg => {
        if (cfg?.default_recipient) {
          setEmailRecipients(cfg.default_recipient);
        }
      })
      .catch(() => {});
  }, []);

  // Whenever base vectors or exposure changes, recompute the rescored metrics
  useEffect(() => {
    if (baseCvss31) {
      const rescored31 = rescoreCvss31ForExposure(baseCvss31, exposure);
      setRescoredCvss31(rescored31);
    }
    if (baseCvss40) {
      const rescored40 = rescoreCvss40ForExposure(baseCvss40, exposure);
      setRescoredCvss40(rescored40);
    }
  }, [baseCvss31, baseCvss40, exposure]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchCveVectors(cveInput);
  };

  // --- Batch Excel CVE Upload, Deterministic Analysis, CSV Export & Email Trigger ---
  const buildBatchCsv = (rows: BatchAnalysedCveRow[]): string => {
    const csvEscape = (val: unknown) => {
      const str = String(val ?? "");
      return `"${str.replace(/"/g, '""')}"`;
    };
    const headers = [
      "Row #",
      "CVE ID",
      "Resolution Status",
      "Primary Feed Source",
      "NVD Vuln Status",
      "Uploaded Vendor",
      "Uploaded Product",
      "Uploaded Version",
      "Uploaded Hostname",
      "Exposure",
      "NVD v3.1 Score",
      "CNA v3.1 Score",
      "CISA ADP v3.1 Score",
      "OSV v3.1 Score",
      "CVSS v3.1 Base Score",
      "CVSS v3.1 Base Severity",
      "CVSS v3.1 Rescored Score",
      "CVSS v3.1 Rescored Severity",
      "CVSS v3.1 Effective Vector",
      "CVSS v3.1 Source",
      "CVSS v4.0 Base Score",
      "CVSS v4.0 Base Severity",
      "CVSS v4.0 Rescored Score",
      "CVSS v4.0 Rescored Severity",
      "CVSS v4.0 Effective Vector",
      "CVSS v4.0 Source",
      "Affected Products & Fixed Versions",
      "Owner / PIC Email",
      "Notes / Error"
    ];

    const lines = [headers.map(csvEscape).join(",")];
    rows.forEach(r => {
      const line = [
        r.row_index,
        r.cve_id,
        r.success ? "Resolved" : "Unreachable",
        r.resolution_source,
        r.vuln_status,
        r.vendor,
        r.product,
        r.version,
        r.hostname,
        r.exposure,
        r.source_scores?.nvd?.v31 ?? "",
        r.source_scores?.cna?.v31 ?? "",
        r.source_scores?.adp?.v31 ?? "",
        r.source_scores?.osv?.v31 ?? "",
        r.cvss31 ? r.cvss31.baseScore.toFixed(1) : "",
        r.cvss31 ? r.cvss31.baseSeverity : "",
        r.cvss31 ? (r.cvss31.adjustedScore ?? r.cvss31.baseScore).toFixed(1) : "",
        r.cvss31 ? (r.cvss31.adjustedSeverity || r.cvss31.baseSeverity) : "",
        r.cvss31 ? (r.cvss31.adjustedVectorString || r.cvss31.vectorString) : "",
        r.cvss31 ? `${r.cvss31.sourceType}${r.cvss31.sourceName ? ` (${r.cvss31.sourceName})` : ""}` : "",
        r.cvss40 ? r.cvss40.baseScore.toFixed(1) : "",
        r.cvss40 ? r.cvss40.baseSeverity : "",
        r.cvss40 ? (r.cvss40.adjustedScore ?? r.cvss40.baseScore).toFixed(1) : "",
        r.cvss40 ? (r.cvss40.adjustedSeverity || r.cvss40.baseSeverity) : "",
        r.cvss40 ? (r.cvss40.adjustedVectorString || r.cvss40.vectorString) : "",
        r.cvss40 ? `${r.cvss40.sourceType}${r.cvss40.sourceName ? ` (${r.cvss40.sourceName})` : ""}` : "",
        r.affected_summary,
        r.owner_email,
        r.error || r.notes || ""
      ];
      lines.push(line.map(csvEscape).join(","));
    });

    return "\uFEFF" + lines.join("\n");
  };

  const handleDownloadBatchCsv = () => {
    if (batchResults.length === 0) return;
    const csv = buildBatchCsv(batchResults);
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `cvss_batch_analysis_${new Date().toISOString().split("T")[0]}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExcelFileSelected = async (file: File | null) => {
    if (!file) return;
    const ext = file.name.split(".").pop()?.toLowerCase();
    if (!["xlsx", "xls", "csv"].includes(ext || "")) {
      setBatchError("Unsupported file format. Please upload a .xlsx, .xls, or .csv Excel file containing CVE details.");
      return;
    }

    setUploadingExcel(true);
    setBatchError(null);
    setEmailStatus(null);
    setBatchResults([]);
    setBatchSummary(null);

    try {
      const base64Data = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const result = String(reader.result || "");
          const commaIdx = result.indexOf(",");
          resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
        };
        reader.onerror = () => reject(new Error("Failed to read file."));
        reader.readAsDataURL(file);
      });

      const res = await fetch("/api/v1/cvss/parse-excel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileData: base64Data, fileName: file.name })
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `Failed to parse Excel file (HTTP ${res.status})`);
      }

      setUploadMeta({
        file_name: data.file_name,
        sheet_name: data.sheet_name,
        total_raw_rows: data.total_raw_rows,
        parsed_count: data.parsed_count,
        skipped_rows: data.skipped_rows,
        detected_columns: data.detected_columns || []
      });
      setParsedRows(data.rows || []);
      setEmailSubject(
        `[SEC_ADVISOR] Batch CVSS Analysis Report (${data.parsed_count} CVEs - ${file.name})`
      );
    } catch (err: any) {
      setBatchError(err.message || "Failed to upload and parse Excel file.");
      setUploadMeta(null);
      setParsedRows([]);
    } finally {
      setUploadingExcel(false);
    }
  };

  const resolveRecipientList = (rows: BatchAnalysedCveRow[]) => {
    const manualList = emailRecipients
      .split(/[,;\s]+/)
      .map(s => s.trim())
      .filter(Boolean);
    const excelEmails = includeExcelRowEmails
      ? rows
          .map(r => r.owner_email)
          .flatMap(v => String(v || "").split(/[,;\s]+/))
          .map(s => s.trim())
          .filter(s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s))
      : [];
    return Array.from(new Set([...manualList, ...excelEmails]));
  };

  const handleTriggerBatchEmail = async (
    targetResults: BatchAnalysedCveRow[] = batchResults,
    targetSummary: BatchAnalysisSummary | null = batchSummary
  ) => {
    if (targetResults.length === 0) return;
    const recipients = resolveRecipientList(targetResults);
    if (recipients.length === 0) {
      setEmailStatus({
        type: "error",
        message: "Enter at least one recipient email address (or include valid Owner Emails in the uploaded Excel)."
      });
      return;
    }

    setSendingEmail(true);
    setEmailStatus(null);
    try {
      const csvContent = attachCsvToEmail ? buildBatchCsv(targetResults) : "";
      const res = await fetch("/api/v1/cvss/batch-email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipients,
          subject: emailSubject,
          results: targetResults,
          summary: targetSummary || {},
          attach_csv: attachCsvToEmail,
          csv_content: csvContent
        })
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        setEmailStatus({
          type: "error",
          message: data.error || `Failed to send email (HTTP ${res.status})`,
          smtpMissing: data.smtp_configured === false
        });
        return;
      }
      setEmailStatus({
        type: "success",
        message: `Email report sent to ${(data.recipients || recipients).join(", ")}${attachCsvToEmail ? " (CSV attached)" : ""}.`
      });
    } catch (err: any) {
      setEmailStatus({
        type: "error",
        message: err.message || "Unexpected error triggering email report."
      });
    } finally {
      setSendingEmail(false);
    }
  };

  const handleRunBatchAnalyse = async () => {
    if (parsedRows.length === 0) {
      setBatchError("Please upload an Excel or CSV file containing CVE IDs first.");
      return;
    }

    setBatchAnalysing(true);
    setBatchError(null);
    setEmailStatus(null);

    try {
      const res = await fetch("/api/v1/cvss/batch-analyse", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rows: parsedRows,
          default_exposure: batchExposure
        })
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `Batch analysis failed (HTTP ${res.status})`);
      }

      const nextResults: BatchAnalysedCveRow[] = data.results || [];
      const nextSummary: BatchAnalysisSummary | null = data.summary || null;
      setBatchResults(nextResults);
      setBatchSummary(nextSummary);

      if (autoTriggerEmail && nextResults.length > 0) {
        await handleTriggerBatchEmail(nextResults, nextSummary);
      }
    } catch (err: any) {
      setBatchError(err.message || "Batch analysis failed.");
    } finally {
      setBatchAnalysing(false);
    }
  };

  const handleClearBatchUpload = () => {
    setUploadMeta(null);
    setParsedRows([]);
    setBatchResults([]);
    setBatchSummary(null);
    setBatchError(null);
    setEmailStatus(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const buildMailtoHref = () => {
    const recipients = resolveRecipientList(batchResults).join(",");
    const subject = encodeURIComponent(
      emailSubject || `[SEC_ADVISOR] Batch CVSS Analysis Report (${batchResults.length} CVEs)`
    );
    const lines = batchResults.slice(0, 25).map(r => {
      const v31 = r.cvss31
        ? `${r.cvss31.baseScore.toFixed(1)} -> ${(r.cvss31.adjustedScore ?? r.cvss31.baseScore).toFixed(1)} (${r.cvss31.adjustedSeverity || r.cvss31.baseSeverity})`
        : "N/A";
      const v40 = r.cvss40
        ? `${r.cvss40.baseScore.toFixed(1)} -> ${(r.cvss40.adjustedScore ?? r.cvss40.baseScore).toFixed(1)} (${r.cvss40.adjustedSeverity || r.cvss40.baseSeverity})`
        : "N/A";
      return `${r.cve_id} | ${r.resolution_source} | CVSS 3.1: ${v31} | CVSS 4.0: ${v40} | ${r.affected_summary || r.error || ""}`;
    });
    const body = encodeURIComponent(
      `Batch CVE CVSS Analysis Summary (${batchResults.length} rows):\n\n` +
        lines.join("\n") +
        (batchResults.length > 25 ? `\n\n...and ${batchResults.length - 25} more rows (attach downloaded CSV).` : "")
    );
    return `mailto:${recipients}?subject=${subject}&body=${body}`;
  };

  const getSeverityBadgeColor = (severity?: string) => {
    switch (severity) {
      case "CRITICAL":
        return "bg-rose-500/10 text-rose-600 border-rose-500/30";
      case "HIGH":
        return "bg-amber-500/10 text-amber-600 border-amber-500/30";
      case "MEDIUM":
        return "bg-amber-500/10 text-amber-500 border-amber-500/20";
      case "LOW":
        return "bg-emerald-500/10 text-emerald-600 border-emerald-500/30";
      default:
        return "bg-slate-500/10 text-slate-600 border-slate-500/30";
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="w-10 h-10 rounded-xl bg-indigo-50 border border-indigo-100 flex items-center justify-center text-indigo-600 shadow-xs">
                <Sliders className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-xl font-black text-slate-900 tracking-tight flex items-center gap-2">
                  CVSS Vector Analyser
                  <span className="text-[10px] font-bold uppercase tracking-wider bg-indigo-100 text-indigo-700 px-2 py-0.5 rounded-full border border-indigo-200">
                    CVSS 3.1 & 4.0
                  </span>
                </h1>
                <p className="text-xs text-slate-500 mt-0.5">
                  Rescore official vulnerability vectors based on host network exposure using FIRST Environmental Metrics (<code className="text-indigo-600 font-semibold">MAV:A</code> Adjacent Network).
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Form Controls: CVE Input + Exposure Dropdown */}
        <form onSubmit={handleSearchSubmit} className="mt-6 pt-5 border-t border-slate-100 grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          {/* CVE Input Field */}
          <div className="md:col-span-6 space-y-1.5">
            <label className="text-xs font-bold text-slate-700 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 text-indigo-600" />
              Target CVE ID
            </label>
            <div className="relative">
              <input
                type="text"
                value={cveInput}
                onChange={(e) => setCveInput(e.target.value)}
                placeholder="e.g. CVE-2024-3094, CVE-2024-38063"
                className="w-full bg-slate-50 border border-slate-300 rounded-xl px-3.5 py-2.5 text-sm font-mono font-semibold text-slate-800 placeholder-slate-400 focus:outline-hidden focus:ring-2 focus:ring-indigo-500 focus:bg-white transition-all"
              />
              <button
                type="submit"
                disabled={loading}
                className="absolute right-1.5 top-1.5 bottom-1.5 px-3 bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold rounded-lg flex items-center gap-1.5 transition-colors disabled:opacity-50 cursor-pointer shadow-xs"
              >
                {loading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
                Analyze
              </button>
            </div>
          </div>

          {/* Server Exposure Dropdown */}
          <div className="md:col-span-4 space-y-1.5">
            <label className="text-xs font-bold text-slate-700 flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5 text-indigo-600" />
              Server Exposure Setting
            </label>
            <div className="relative">
              <select
                value={exposure}
                onChange={(e) => setExposure(e.target.value as "Internet" | "Intranet")}
                className="w-full bg-slate-50 border border-slate-300 rounded-xl px-3.5 py-2.5 text-sm font-bold text-slate-800 focus:outline-hidden focus:ring-2 focus:ring-indigo-500 focus:bg-white transition-all cursor-pointer appearance-none"
              >
                <option value="Intranet">🏢 Intranet (Non-Internet Facing / Internal)</option>
                <option value="Internet">🌐 Internet (Public Facing / Edge Host)</option>
              </select>
              <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center px-3 text-slate-500">
                {exposure === "Internet" ? (
                  <Globe className="h-4 w-4 text-rose-500" />
                ) : (
                  <Lock className="h-4 w-4 text-emerald-600" />
                )}
              </div>
            </div>
          </div>

          {/* Exposure Summary Action */}
          <div className="md:col-span-2">
            <div className={`p-2.5 rounded-xl border text-center transition-all ${
              exposure === "Intranet"
                ? "bg-emerald-50/70 border-emerald-200 text-emerald-800"
                : "bg-rose-50/70 border-rose-200 text-rose-800"
            }`}>
              <span className="text-[10px] font-bold uppercase tracking-wider block">
                {exposure === "Intranet" ? "Score Reduced" : "Score Preserved"}
              </span>
              <span className="text-xs font-extrabold flex items-center justify-center gap-1 mt-0.5">
                {exposure === "Intranet" ? (
                  <>
                    <TrendingDown className="h-3.5 w-3.5 text-emerald-600" />
                    MAV: Adjacent (A)
                  </>
                ) : (
                  <>
                    <Globe className="h-3.5 w-3.5 text-rose-500" />
                    AV: Network (N)
                  </>
                )}
              </span>
            </div>
          </div>
        </form>

        {error && (
          <div className="mt-4 p-4 bg-amber-50 border border-amber-300 rounded-xl text-amber-900 text-xs space-y-2">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 mt-0.5" />
              <div className="space-y-1">
                <span className="font-bold text-amber-950 block">External Threat Intelligence Feeds Unreachable</span>
                <p className="leading-relaxed">{error}</p>
              </div>
            </div>
            {cveDetails?.attempted_sources && cveDetails.attempted_sources.length > 0 && (
              <div className="mt-2 pt-2 border-t border-amber-200/80 text-[11px] text-amber-800">
                <span className="font-semibold block mb-1">Endpoints probed from container:</span>
                <div className="flex flex-wrap gap-1.5 font-mono">
                  {cveDetails.attempted_sources.map((src, i) => (
                    <span key={i} className="px-2 py-0.5 bg-amber-100 rounded border border-amber-200">
                      {src}
                    </span>
                  ))}
                </div>
              </div>
            )}
            <div className="pt-2 text-[11px] text-amber-700 flex items-center gap-1.5">
              <Info className="h-3.5 w-3.5 shrink-0 text-amber-600" />
              <span>
                Tip: Run the <strong>Administration ➔ Self Test / Shakedown</strong> suite to test live container socket egress to all required endpoints.
              </span>
            </div>
          </div>
        )}
      </div>

      {/* CVE Metadata Card */}
      {cveDetails && (
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
          <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
            <div className="space-y-1.5 flex-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-lg font-black text-slate-900 font-mono tracking-tight">
                  {cveDetails.cve_id}
                </span>
                {cveDetails.is_nvd_assessed ? (
                  <span className="inline-flex items-center gap-1 text-[11px] font-bold bg-emerald-100 text-emerald-800 px-2.5 py-0.5 rounded-full border border-emerald-200">
                    <CheckCircle2 className="h-3 w-3 text-emerald-600" />
                    NVD Analyzed (Primary)
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[11px] font-bold bg-amber-100 text-amber-800 px-2.5 py-0.5 rounded-full border border-amber-200">
                    <AlertTriangle className="h-3 w-3 text-amber-600" />
                    {cveDetails.vuln_status || "Awaiting NVD Analysis"} (CNA Score Active)
                  </span>
                )}
                <span className="text-[11px] font-semibold text-slate-400 bg-slate-100 px-2 py-0.5 rounded-md border border-slate-200">
                  Source: {cveDetails.resolution_source}
                </span>
              </div>

              {cveDetails.title && (
                <h3 className="text-sm font-bold text-slate-800">
                  {cveDetails.title}
                </h3>
              )}

              <p className="text-xs text-slate-600 leading-relaxed max-w-4xl line-clamp-2">
                {cveDetails.description || "No official description published."}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <a
                href={`https://nvd.nist.gov/vuln/detail/${cveDetails.cve_id}`}
                target="_blank"
                rel="noreferrer"
                className="text-xs font-bold text-indigo-600 hover:text-indigo-800 bg-indigo-50 hover:bg-indigo-100 px-3 py-1.5 rounded-lg border border-indigo-100 flex items-center gap-1.5 transition-colors"
              >
                NVD Record <ExternalLink className="h-3 w-3" />
              </a>
              <a
                href={`https://www.cve.org/CVERecord?id=${cveDetails.cve_id}`}
                target="_blank"
                rel="noreferrer"
                className="text-xs font-bold text-slate-600 hover:text-slate-800 bg-slate-100 hover:bg-slate-200 px-3 py-1.5 rounded-lg border border-slate-200 flex items-center gap-1.5 transition-colors"
              >
                CVE.org <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
        </div>
      )}

      {/* Two Column Side-by-Side: CVSS 3.1 vs CVSS 4.0 Rescore Panes */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* ======================================================== */}
        {/* CVSS v3.1 Card */}
        {/* ======================================================== */}
        <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-xs flex flex-col justify-between">
          <div>
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-blue-50 text-blue-600 flex items-center justify-center font-black text-xs border border-blue-100">
                  3.1
                </div>
                <div>
                  <h2 className="text-sm font-extrabold text-slate-900">CVSS v3.1 Assessment</h2>
                  <span className="text-[10px] text-slate-400 font-medium">Standard Vulnerability Scoring</span>
                </div>
              </div>

              {baseCvss31 && (
                <span className="text-[11px] font-bold text-slate-500 bg-slate-100 px-2.5 py-0.5 rounded-md border border-slate-200">
                  {baseCvss31.sourceType}
                </span>
              )}
            </div>

            {/* Score Comparison Display */}
            {baseCvss31 && rescoredCvss31 && (
              <div className="p-5 bg-slate-50/50 border-b border-slate-100">
                <div className="grid grid-cols-2 gap-4">
                  {/* Original Score */}
                  <div className="bg-white p-4 rounded-xl border border-slate-200 text-center">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-1">
                      Base Live Score
                    </span>
                    <div className="flex items-baseline justify-center gap-1">
                      <span className="text-3xl font-black text-slate-900">
                        {baseCvss31.baseScore.toFixed(1)}
                      </span>
                      <span className="text-xs font-bold text-slate-400">/ 10</span>
                    </div>
                    <span className={`inline-block mt-2 text-[10px] font-extrabold px-2 py-0.5 rounded-full border ${getSeverityBadgeColor(baseCvss31.baseSeverity)}`}>
                      {baseCvss31.baseSeverity}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">
                      Attack Vector: <strong className="text-slate-600">AV:{baseCvss31.av}</strong>
                    </span>
                  </div>

                  {/* Rescored Score for Exposure */}
                  <div className={`p-4 rounded-xl border text-center transition-all ${
                    exposure === "Intranet"
                      ? "bg-emerald-50/80 border-emerald-300 shadow-xs"
                      : "bg-white border-slate-200"
                  }`}>
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 block mb-1 flex items-center justify-center gap-1">
                      {exposure === "Intranet" ? (
                        <>
                          <TrendingDown className="h-3 w-3 text-emerald-600" />
                          Intranet Rescored
                        </>
                      ) : (
                        "Internet Exposed"
                      )}
                    </span>
                    <div className="flex items-baseline justify-center gap-1">
                      <span className={`text-3xl font-black ${
                        exposure === "Intranet" && (rescoredCvss31.adjustedScore || 0) < baseCvss31.baseScore
                          ? "text-emerald-700"
                          : "text-slate-900"
                      }`}>
                        {(rescoredCvss31.adjustedScore || rescoredCvss31.baseScore).toFixed(1)}
                      </span>
                      <span className="text-xs font-bold text-slate-400">/ 10</span>
                    </div>
                    <span className={`inline-block mt-2 text-[10px] font-extrabold px-2 py-0.5 rounded-full border ${getSeverityBadgeColor(rescoredCvss31.adjustedSeverity)}`}>
                      {rescoredCvss31.adjustedSeverity}
                    </span>
                    <span className="text-[10px] text-slate-500 block mt-1">
                      {exposure === "Intranet" ? (
                        <span className="text-emerald-700 font-bold">
                          MAV: Adjacent (A)
                        </span>
                      ) : (
                        <span>MAV: Network (N)</span>
                      )}
                    </span>
                  </div>
                </div>

                {/* Score Difference Pill */}
                {exposure === "Intranet" && (rescoredCvss31.adjustedScore || 0) < baseCvss31.baseScore && (
                  <div className="mt-3 p-2 bg-emerald-100/70 border border-emerald-200 rounded-lg flex items-center justify-between text-xs text-emerald-900 font-medium">
                    <span className="flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                      Exposure Discount Applied:
                    </span>
                    <span className="font-extrabold font-mono text-emerald-700">
                      -{(baseCvss31.baseScore - (rescoredCvss31.adjustedScore || 0)).toFixed(1)} pts
                    </span>
                  </div>
                )}
              </div>
            )}

            {/* Vector Breakdown */}
            {rescoredCvss31 && (
              <div className="p-5 space-y-4">
                <div>
                  <span className="text-xs font-bold text-slate-700 block mb-1">
                    Effective Vector String:
                  </span>
                  <div className="bg-slate-900 text-slate-100 p-2.5 rounded-lg font-mono text-xs break-all shadow-inner">
                    {rescoredCvss31.adjustedVectorString || rescoredCvss31.vectorString}
                  </div>
                </div>

                {/* Metrics Matrix Table */}
                <div className="grid grid-cols-4 gap-2 text-center text-xs">
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200">
                    <span className="text-[10px] font-bold text-slate-400 block">AV</span>
                    <span className="font-extrabold text-slate-800 font-mono">
                      {rescoredCvss31.av}
                    </span>
                  </div>
                  <div className={`p-2 rounded-lg border font-mono ${
                    exposure === "Intranet" ? "bg-emerald-50 border-emerald-300 text-emerald-800" : "bg-slate-50 border-slate-200 text-slate-800"
                  }`}>
                    <span className="text-[10px] font-bold text-slate-400 block">MAV</span>
                    <span className="font-extrabold">
                      {rescoredCvss31.mav || "N"}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">AC</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss31.ac}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">PR</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss31.pr}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">UI</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss31.ui}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">Scope</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss31.s}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">C / I / A</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss31.c}/{rescoredCvss31.i}/{rescoredCvss31.a}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">Formula</span>
                    <span className="font-extrabold text-indigo-600">
                      FIRST 3.1
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="p-3 bg-slate-100/70 border-t border-slate-200 text-[11px] text-slate-500 flex items-center justify-between">
            <span>Formula standard: <strong>NIST / FIRST CVSS v3.1</strong></span>
            <span>Origin: {baseCvss31?.sourceName || "NVD"}</span>
          </div>
        </div>

        {/* ======================================================== */}
        {/* CVSS v4.0 Card */}
        {/* ======================================================== */}
        <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-xs flex flex-col justify-between">
          <div>
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-indigo-50 text-indigo-600 flex items-center justify-center font-black text-xs border border-indigo-100">
                  4.0
                </div>
                <div>
                  <h2 className="text-sm font-extrabold text-slate-900">CVSS v4.0 Assessment</h2>
                  <span className="text-[10px] text-slate-400 font-medium">Next-Generation MacroVector Standard</span>
                </div>
              </div>

              {baseCvss40 && (
                <span className={`text-[11px] font-bold px-2.5 py-0.5 rounded-md border ${
                  baseCvss40.sourceType === "Synthesized"
                    ? "bg-purple-50 text-purple-700 border-purple-200"
                    : "bg-slate-100 text-slate-600 border-slate-200"
                }`}>
                  {baseCvss40.sourceType === "Synthesized" ? "✨ Synthesized from v3.1" : baseCvss40.sourceType}
                </span>
              )}
            </div>

            {/* Score Comparison Display */}
            {baseCvss40 && rescoredCvss40 && (
              <div className="p-5 bg-slate-50/50 border-b border-slate-100">
                <div className="grid grid-cols-2 gap-4">
                  {/* Original Score */}
                  <div className="bg-white p-4 rounded-xl border border-slate-200 text-center">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-1">
                      Base Live Score
                    </span>
                    <div className="flex items-baseline justify-center gap-1">
                      <span className="text-3xl font-black text-slate-900">
                        {baseCvss40.baseScore.toFixed(1)}
                      </span>
                      <span className="text-xs font-bold text-slate-400">/ 10</span>
                    </div>
                    <span className={`inline-block mt-2 text-[10px] font-extrabold px-2 py-0.5 rounded-full border ${getSeverityBadgeColor(baseCvss40.baseSeverity)}`}>
                      {baseCvss40.baseSeverity}
                    </span>
                    <span className="text-[10px] text-slate-400 block mt-1">
                      Attack Vector: <strong className="text-slate-600">AV:{baseCvss40.av}</strong>
                    </span>
                  </div>

                  {/* Rescored Score for Exposure */}
                  <div className={`p-4 rounded-xl border text-center transition-all ${
                    exposure === "Intranet"
                      ? "bg-emerald-50/80 border-emerald-300 shadow-xs"
                      : "bg-white border-slate-200"
                  }`}>
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 block mb-1 flex items-center justify-center gap-1">
                      {exposure === "Intranet" ? (
                        <>
                          <TrendingDown className="h-3 w-3 text-emerald-600" />
                          Intranet Rescored
                        </>
                      ) : (
                        "Internet Exposed"
                      )}
                    </span>
                    <div className="flex items-baseline justify-center gap-1">
                      <span className={`text-3xl font-black ${
                        exposure === "Intranet" && (rescoredCvss40.adjustedScore || 0) < baseCvss40.baseScore
                          ? "text-emerald-700"
                          : "text-slate-900"
                      }`}>
                        {(rescoredCvss40.adjustedScore || rescoredCvss40.baseScore).toFixed(1)}
                      </span>
                      <span className="text-xs font-bold text-slate-400">/ 10</span>
                    </div>
                    <span className={`inline-block mt-2 text-[10px] font-extrabold px-2 py-0.5 rounded-full border ${getSeverityBadgeColor(rescoredCvss40.adjustedSeverity)}`}>
                      {rescoredCvss40.adjustedSeverity}
                    </span>
                    <span className="text-[10px] text-slate-500 block mt-1">
                      {exposure === "Intranet" ? (
                        <span className="text-emerald-700 font-bold">
                          MAV: Adjacent (A)
                        </span>
                      ) : (
                        <span>MAV: Network (N)</span>
                      )}
                    </span>
                  </div>
                </div>

                {/* Score Difference Pill */}
                {exposure === "Intranet" && (rescoredCvss40.adjustedScore || 0) < baseCvss40.baseScore && (
                  <div className="mt-3 p-2 bg-emerald-100/70 border border-emerald-200 rounded-lg flex items-center justify-between text-xs text-emerald-900 font-medium">
                    <span className="flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                      Exposure Discount Applied:
                    </span>
                    <span className="font-extrabold font-mono text-emerald-700">
                      -{(baseCvss40.baseScore - (rescoredCvss40.adjustedScore || 0)).toFixed(1)} pts
                    </span>
                  </div>
                )}
              </div>
            )}

            {/* Vector Breakdown */}
            {rescoredCvss40 && (
              <div className="p-5 space-y-4">
                <div>
                  <span className="text-xs font-bold text-slate-700 block mb-1">
                    Effective Vector String:
                  </span>
                  <div className="bg-slate-900 text-slate-100 p-2.5 rounded-lg font-mono text-xs break-all shadow-inner">
                    {rescoredCvss40.adjustedVectorString || rescoredCvss40.vectorString}
                  </div>
                </div>

                {/* Metrics Matrix Table */}
                <div className="grid grid-cols-4 gap-2 text-center text-xs">
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">AV</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss40.av}
                    </span>
                  </div>
                  <div className={`p-2 rounded-lg border font-mono ${
                    exposure === "Intranet" ? "bg-emerald-50 border-emerald-300 text-emerald-800" : "bg-slate-50 border-slate-200 text-slate-800"
                  }`}>
                    <span className="text-[10px] font-bold text-slate-400 block">MAV</span>
                    <span className="font-extrabold">
                      {rescoredCvss40.mav || "N"}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">AC / AT</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss40.ac}/{rescoredCvss40.at}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono">
                    <span className="text-[10px] font-bold text-slate-400 block">PR / UI</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss40.pr}/{rescoredCvss40.ui}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono col-span-2">
                    <span className="text-[10px] font-bold text-slate-400 block">Vuln System (VC/VI/VA)</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss40.vc}/{rescoredCvss40.vi}/{rescoredCvss40.va}
                    </span>
                  </div>
                  <div className="p-2 bg-slate-50 rounded-lg border border-slate-200 font-mono col-span-2">
                    <span className="text-[10px] font-bold text-slate-400 block">Subseq System (SC/SI/SA)</span>
                    <span className="font-extrabold text-slate-800">
                      {rescoredCvss40.sc}/{rescoredCvss40.si}/{rescoredCvss40.sa}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="p-3 bg-slate-100/70 border-t border-slate-200 text-[11px] text-slate-500 flex items-center justify-between">
            <span>Formula standard: <strong>FIRST CVSS v4.0 MacroVectors</strong></span>
            <span>Origin: {baseCvss40?.sourceName || "NVD/CVE.org"}</span>
          </div>
        </div>
      </div>

      {/* Affected Products Matrix (NVD -> CNA -> CISA -> OSV, Zero AI) */}
      {cveDetails && (
        <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-xs">
          <div className="p-5 border-b border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-emerald-50 text-emerald-600 flex items-center justify-center border border-emerald-100">
                <Package className="h-4 w-4" />
              </div>
              <div>
                <h2 className="text-sm font-extrabold text-slate-900 flex items-center gap-2">
                  Affected Products &amp; Version Remediation Matrix
                  {cveDetails.affected_products && (
                    <span className="text-[11px] font-bold bg-slate-100 text-slate-700 px-2 py-0.5 rounded-full border border-slate-200">
                      {cveDetails.affected_products.length} {cveDetails.affected_products.length === 1 ? "product" : "products"}
                    </span>
                  )}
                </h2>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Deterministic API lookup order: <strong>NVD (CPE list)</strong> ➔ <strong>CNA (CVE.org)</strong> ➔ <strong>CISA (ADP)</strong> ➔ <strong>OSV (Open-Source)</strong>
                </p>
              </div>
            </div>

            {cveDetails.affected_sources_status && (
              <div className="flex items-center gap-1.5 flex-wrap text-[10px] font-bold">
                {(
                  [
                    { key: "nvd", label: "NVD CPE" },
                    { key: "cna", label: "CNA" },
                    { key: "cisa", label: "CISA ADP" },
                    { key: "osv", label: "OSV" }
                  ] as const
                ).map((src, idx) => {
                  const st = cveDetails.affected_sources_status![src.key];
                  return (
                    <React.Fragment key={src.key}>
                      <span
                        className={`px-2 py-1 rounded-md border inline-flex items-center gap-1 ${
                          !st.reachable
                            ? "bg-amber-50 text-amber-700 border-amber-200"
                            : st.count > 0
                            ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                            : "bg-slate-50 text-slate-500 border-slate-200"
                        }`}
                        title={
                          !st.reachable
                            ? `${src.label} endpoint unreachable or rate-limited`
                            : `${src.label}: ${st.count} raw entries found`
                        }
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            !st.reachable
                              ? "bg-amber-500"
                              : st.count > 0
                              ? "bg-emerald-500"
                              : "bg-slate-400"
                          }`}
                        />
                        {src.label}
                        {st.reachable && st.count > 0 ? ` (${st.count})` : !st.reachable ? " (N/A)" : ""}
                      </span>
                      {idx < 3 && <ChevronRight className="h-3 w-3 text-slate-300" />}
                    </React.Fragment>
                  );
                })}
              </div>
            )}
          </div>

          {cveDetails.affected_products && cveDetails.affected_products.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-[11px] font-bold uppercase tracking-wider text-slate-500">
                    <th className="py-3 px-4">Vendor</th>
                    <th className="py-3 px-4">Product</th>
                    <th className="py-3 px-4">Affected Version</th>
                    <th className="py-3 px-4">Fixed in / Not Affected from</th>
                    <th className="py-3 px-4">Listed by</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {cveDetails.affected_products.map((item, prodIdx) => {
                    const ranges = item.ranges.length > 0
                      ? item.ranges
                      : [{ affected_version: "Unspecified", fixed_in: null, sources: item.sources }];
                    const multiSource = item.sources.length >= 2;
                    const listedBadgeClass = multiSource
                      ? "bg-indigo-50 text-indigo-700 border-indigo-200"
                      : item.sources[0] === "NVD"
                      ? "bg-blue-50 text-blue-700 border-blue-200"
                      : item.sources[0] === "CNA"
                      ? "bg-purple-50 text-purple-700 border-purple-200"
                      : item.sources[0] === "CISA"
                      ? "bg-teal-50 text-teal-700 border-teal-200"
                      : "bg-cyan-50 text-cyan-700 border-cyan-200";

                    return ranges.map((range, rangeIdx) => (
                      <tr
                        key={`${prodIdx}-${rangeIdx}`}
                        className="hover:bg-slate-50/70 transition-colors"
                      >
                        {rangeIdx === 0 && (
                          <>
                            <td
                              rowSpan={ranges.length}
                              className="py-3 px-4 font-bold text-slate-800 align-top border-r border-slate-100"
                            >
                              {item.vendor}
                            </td>
                            <td
                              rowSpan={ranges.length}
                              className="py-3 px-4 font-extrabold text-slate-900 align-top border-r border-slate-100"
                            >
                              {item.product}
                            </td>
                          </>
                        )}
                        <td className="py-2.5 px-4 font-mono text-slate-700 align-top">
                          <span className="inline-block bg-rose-50/70 text-rose-800 border border-rose-200/80 px-2 py-0.5 rounded-md font-semibold">
                            {range.affected_version}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono align-top">
                          {range.fixed_in ? (
                            <span className="inline-flex items-center gap-1 bg-emerald-50 text-emerald-800 border border-emerald-200 px-2 py-0.5 rounded-md font-bold">
                              <ShieldCheck className="h-3 w-3 text-emerald-600 shrink-0" />
                              {range.fixed_in}
                            </span>
                          ) : (
                            <span className="text-slate-400 italic font-sans">Not specified</span>
                          )}
                        </td>
                        {rangeIdx === 0 && (
                          <td
                            rowSpan={ranges.length}
                            className="py-3 px-4 align-top border-l border-slate-100"
                          >
                            <span
                              className={`inline-flex items-center gap-1 text-[11px] font-bold px-2.5 py-1 rounded-full border whitespace-nowrap ${listedBadgeClass}`}
                            >
                              {item.listed_by}
                            </span>
                          </td>
                        )}
                      </tr>
                    ));
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-6 text-center text-xs text-slate-500">
              No affected product or version range entries were published across NVD, CNA, CISA, or OSV for{" "}
              <span className="font-mono font-bold text-slate-700">{cveDetails.cve_id}</span>.
            </div>
          )}
        </div>
      )}

      {/* ===================================================================== */}
      {/* Batch Excel CVE Analyser (NVD, CVE.org CNA, CISA ADP, OSV — Zero AI) */}
      {/* ===================================================================== */}
      <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden shadow-xs">
        <div className="p-5 border-b border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-50 border border-indigo-100 flex items-center justify-center text-indigo-600 shadow-xs shrink-0">
              <FileSpreadsheet className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-black text-slate-900 tracking-tight flex items-center gap-2 flex-wrap">
                Batch Excel CVE CVSS Analyser
                <span className="text-[10px] font-bold uppercase tracking-wider bg-emerald-100 text-emerald-700 px-2 py-0.5 rounded-full border border-emerald-200">
                  NVD · CVE.org · CISA ADP · OSV
                </span>
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Upload an Excel (<code className="text-indigo-600 font-semibold">.xlsx</code>, <code className="text-indigo-600 font-semibold">.xls</code>, or <code className="text-indigo-600 font-semibold">.csv</code>) with CVE details to score CVSS 3.1 &amp; 4.0 deterministically via live APIs, download CSV, and trigger email reports.
              </p>
            </div>
          </div>

          <a
            href="/api/v1/cvss/sample-excel"
            download="cvss_batch_sample_template.xlsx"
            className="inline-flex items-center gap-1.5 text-xs font-bold text-indigo-700 bg-indigo-50 hover:bg-indigo-100 border border-indigo-200 px-3 py-2 rounded-xl transition-colors shrink-0 self-start lg:self-auto"
          >
            <Download className="h-3.5 w-3.5" />
            Sample Excel (.xlsx)
          </a>
        </div>

        <div className="p-5 space-y-5">
          {/* Upload Dropzone & Controls */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            {/* Dropzone */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const droppedFile = e.dataTransfer.files?.[0] || null;
                handleExcelFileSelected(droppedFile);
              }}
              onClick={() => fileInputRef.current?.click()}
              className={`lg:col-span-6 border-2 border-dashed rounded-xl p-4 flex items-center gap-3.5 cursor-pointer transition-all ${
                dragActive
                  ? "border-indigo-500 bg-indigo-50/70"
                  : uploadMeta
                  ? "border-emerald-300 bg-emerald-50/40"
                  : "border-slate-300 bg-slate-50/70 hover:border-indigo-400 hover:bg-indigo-50/30"
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".xlsx,.xls,.csv"
                className="hidden"
                onChange={(e) => handleExcelFileSelected(e.target.files?.[0] || null)}
              />
              <div className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border ${
                uploadMeta
                  ? "bg-emerald-100 text-emerald-700 border-emerald-200"
                  : "bg-white text-indigo-600 border-slate-200"
              }`}>
                {uploadingExcel ? (
                  <RefreshCw className="h-5 w-5 animate-spin" />
                ) : (
                  <Upload className="h-5 w-5" />
                )}
              </div>
              <div className="min-w-0 flex-1">
                {uploadMeta ? (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-extrabold text-slate-900 truncate">
                        {uploadMeta.file_name}
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleClearBatchUpload();
                        }}
                        className="text-slate-400 hover:text-rose-600 p-0.5 rounded"
                        title="Clear uploaded file"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <p className="text-[11px] text-emerald-700 font-semibold mt-0.5">
                      Sheet "{uploadMeta.sheet_name}": {uploadMeta.parsed_count} CVE row{uploadMeta.parsed_count === 1 ? "" : "s"} ready
                      {uploadMeta.skipped_rows > 0 ? ` (${uploadMeta.skipped_rows} skipped without CVE ID)` : ""}
                    </p>
                  </>
                ) : (
                  <>
                    <span className="text-xs font-extrabold text-slate-800 block">
                      Click or drag &amp; drop Excel / CSV with CVE details
                    </span>
                    <span className="text-[11px] text-slate-500 block mt-0.5">
                      Supports <code className="font-mono">.xlsx</code>, <code className="font-mono">.xls</code>, <code className="font-mono">.csv</code> (CVE ID, Product, Host, Exposure, Owner Email)
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Batch Exposure Default */}
            <div className="lg:col-span-3 flex flex-col justify-between bg-slate-50 border border-slate-200 rounded-xl p-3.5">
              <label className="text-[11px] font-bold text-slate-600 flex items-center gap-1.5">
                <Server className="h-3.5 w-3.5 text-indigo-600" />
                Default Exposure (if blank in Excel)
              </label>
              <select
                value={batchExposure}
                onChange={(e) => setBatchExposure(e.target.value as "Internet" | "Intranet")}
                className="mt-2 w-full bg-white border border-slate-300 rounded-lg px-2.5 py-2 text-xs font-bold text-slate-800 focus:outline-hidden focus:ring-2 focus:ring-indigo-500 cursor-pointer"
              >
                <option value="Intranet">Intranet (MAV:A Rescore)</option>
                <option value="Internet">Internet (AV:N Base)</option>
              </select>
            </div>

            {/* Auto-Email Toggle + Analyse CTA */}
            <div className="lg:col-span-3 flex flex-col justify-between bg-slate-50 border border-slate-200 rounded-xl p-3.5 gap-2.5">
              <label className="flex items-center gap-2 text-[11px] font-bold text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={autoTriggerEmail}
                  onChange={(e) => setAutoTriggerEmail(e.target.checked)}
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <Mail className="h-3.5 w-3.5 text-indigo-600 shrink-0" />
                <span>Auto-send email after Analyse</span>
              </label>

              <button
                type="button"
                onClick={handleRunBatchAnalyse}
                disabled={batchAnalysing || uploadingExcel || parsedRows.length === 0}
                className="w-full py-2 px-3 bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-extrabold rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer shadow-xs"
              >
                {batchAnalysing ? (
                  <>
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                    Analysing {parsedRows.length} CVE{parsedRows.length === 1 ? "" : "s"}...
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5" />
                    Analyse ({parsedRows.length})
                  </>
                )}
              </button>
            </div>
          </div>

          {batchError && (
            <div className="p-3.5 bg-rose-50 border border-rose-200 rounded-xl text-rose-900 text-xs flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 text-rose-600 shrink-0 mt-0.5" />
              <span>{batchError}</span>
            </div>
          )}

          {/* Pre-Analysis Uploaded Preview (shown before clicking Analyse) */}
          {parsedRows.length > 0 && batchResults.length === 0 && (
            <div className="border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between text-xs">
                <span className="font-bold text-slate-700">
                  Uploaded CVE Queue ({parsedRows.length} row{parsedRows.length === 1 ? "" : "s"} ready — click <strong>Analyse</strong> to query NVD, CNA, CISA ADP &amp; OSV)
                </span>
                <span className="text-[11px] text-slate-500 font-mono">
                  Columns: {uploadMeta?.detected_columns.join(", ") || "CVE ID"}
                </span>
              </div>
              <div className="max-h-56 overflow-y-auto overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-50/80 border-b border-slate-200 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                      <th className="py-2 px-3">#</th>
                      <th className="py-2 px-3">CVE ID</th>
                      <th className="py-2 px-3">Vendor / Product</th>
                      <th className="py-2 px-3">Version</th>
                      <th className="py-2 px-3">Hostname</th>
                      <th className="py-2 px-3">Exposure</th>
                      <th className="py-2 px-3">Owner Email</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {parsedRows.slice(0, 50).map((r, i) => (
                      <tr key={`${r.row_index}-${r.cve_id}-${i}`} className="hover:bg-slate-50/70">
                        <td className="py-2 px-3 text-slate-400 font-mono">{r.row_index}</td>
                        <td className="py-2 px-3 font-mono font-bold text-indigo-700">{r.cve_id}</td>
                        <td className="py-2 px-3 text-slate-700">{[r.vendor, r.product].filter(Boolean).join(" / ") || "—"}</td>
                        <td className="py-2 px-3 font-mono text-slate-600">{r.version || "—"}</td>
                        <td className="py-2 px-3 font-mono text-slate-600">{r.hostname || "—"}</td>
                        <td className="py-2 px-3 text-slate-600">{r.exposure || `Default (${batchExposure})`}</td>
                        <td className="py-2 px-3 text-slate-600">{r.owner_email || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Batch Analysis Results + CSV Download + Email Trigger */}
          {batchResults.length > 0 && batchSummary && (
            <div className="space-y-4">
              {/* Summary Strip + Export / Email Actions */}
              <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 p-4 bg-slate-50 border border-slate-200 rounded-xl">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="px-2.5 py-1 bg-white border border-slate-200 rounded-lg font-bold text-slate-800">
                    Total: {batchSummary.total_rows}
                  </span>
                  <span className="px-2.5 py-1 bg-emerald-50 border border-emerald-200 rounded-lg font-bold text-emerald-700">
                    Resolved: {batchSummary.analysed_count}
                  </span>
                  {batchSummary.unreachable_count > 0 && (
                    <span className="px-2.5 py-1 bg-amber-50 border border-amber-200 rounded-lg font-bold text-amber-800">
                      Unreachable / Unscored: {batchSummary.unreachable_count}
                    </span>
                  )}
                  <span className="px-2.5 py-1 bg-rose-50 border border-rose-200 rounded-lg font-bold text-rose-700">
                    Critical: {batchSummary.critical_count}
                  </span>
                  <span className="px-2.5 py-1 bg-amber-50 border border-amber-200 rounded-lg font-bold text-amber-700">
                    High: {batchSummary.high_count}
                  </span>
                  <span className="px-2.5 py-1 bg-indigo-50 border border-indigo-200 rounded-lg font-bold text-indigo-700">
                    Exposure Reduced: {batchSummary.exposure_reduced_count}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleDownloadBatchCsv}
                    className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-extrabold rounded-lg inline-flex items-center gap-1.5 transition-colors cursor-pointer shadow-xs"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download CSV
                  </button>
                  <button
                    type="button"
                    onClick={() => handleTriggerBatchEmail(batchResults, batchSummary)}
                    disabled={sendingEmail}
                    className="px-3.5 py-2 bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-extrabold rounded-lg inline-flex items-center gap-1.5 transition-colors cursor-pointer shadow-xs"
                  >
                    {sendingEmail ? (
                      <>
                        <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                        Sending Email...
                      </>
                    ) : (
                      <>
                        <Send className="h-3.5 w-3.5" />
                        Trigger Email Report
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* Email Dispatch Options Bar */}
              <div className="p-4 bg-indigo-50/40 border border-indigo-100 rounded-xl space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                  <div className="md:col-span-5 space-y-1">
                    <label className="text-[11px] font-bold text-slate-700 flex items-center gap-1.5">
                      <Mail className="h-3.5 w-3.5 text-indigo-600" />
                      Email Recipient(s) (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={emailRecipients}
                      onChange={(e) => setEmailRecipients(e.target.value)}
                      placeholder="secops@example.com, team@example.com"
                      className="w-full bg-white border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 focus:outline-hidden focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>
                  <div className="md:col-span-4 space-y-1">
                    <label className="text-[11px] font-bold text-slate-700 block">
                      Email Subject
                    </label>
                    <input
                      type="text"
                      value={emailSubject}
                      onChange={(e) => setEmailSubject(e.target.value)}
                      placeholder="[SEC_ADVISOR] Batch CVSS Analysis Report"
                      className="w-full bg-white border border-slate-300 rounded-lg px-3 py-1.5 text-xs text-slate-800 focus:outline-hidden focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>
                  <div className="md:col-span-3 flex flex-col gap-1.5 text-[11px] font-semibold text-slate-700">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={attachCsvToEmail}
                        onChange={(e) => setAttachCsvToEmail(e.target.checked)}
                        className="rounded border-slate-300 text-indigo-600"
                      />
                      Attach CSV file
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={includeExcelRowEmails}
                        onChange={(e) => setIncludeExcelRowEmails(e.target.checked)}
                        className="rounded border-slate-300 text-indigo-600"
                      />
                      Include Excel Owner Emails
                    </label>
                  </div>
                </div>

                {emailStatus && (
                  <div
                    className={`p-3 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
                      emailStatus.type === "success"
                        ? "bg-emerald-50 border-emerald-200 text-emerald-900"
                        : "bg-amber-50 border-amber-300 text-amber-900"
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      {emailStatus.type === "success" ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0" />
                      )}
                      <span>{emailStatus.message}</span>
                    </div>
                    {emailStatus.smtpMissing && (
                      <a
                        href={buildMailtoHref()}
                        className="px-2.5 py-1 bg-white border border-amber-300 rounded-md font-bold text-amber-900 hover:bg-amber-100 inline-flex items-center gap-1 text-[11px]"
                      >
                        <Mail className="h-3 w-3" />
                        Open Email Draft (mailto)
                      </a>
                    )}
                  </div>
                )}
              </div>

              {/* Analysed Results Table */}
              <div className="border border-slate-200 rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                        <th className="py-2.5 px-3">#</th>
                        <th className="py-2.5 px-3">CVE ID</th>
                        <th className="py-2.5 px-3">Uploaded Asset / Host</th>
                        <th className="py-2.5 px-3">API Sources (NVD · CNA · ADP · OSV)</th>
                        <th className="py-2.5 px-3">CVSS 3.1 (Base ➔ Rescored)</th>
                        <th className="py-2.5 px-3">CVSS 4.0 (Base ➔ Rescored)</th>
                        <th className="py-2.5 px-3">Affected Products &amp; Fixed In</th>
                        <th className="py-2.5 px-3">Owner</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {batchResults.map((row, idx) => (
                        <tr key={`${row.row_index}-${row.cve_id}-${idx}`} className="hover:bg-slate-50/70 align-top">
                          <td className="py-2.5 px-3 font-mono text-slate-400">{row.row_index}</td>
                          <td className="py-2.5 px-3">
                            <button
                              type="button"
                              onClick={() => {
                                setCveInput(row.cve_id);
                                setExposure(row.exposure);
                                fetchCveVectors(row.cve_id);
                              }}
                              className="font-mono font-extrabold text-indigo-700 hover:underline cursor-pointer"
                              title="Load into single CVE inspector above"
                            >
                              {row.cve_id}
                            </button>
                            <span className="block text-[10px] text-slate-500 mt-0.5">
                              {row.exposure}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-slate-700">
                            <div className="font-semibold">
                              {[row.vendor, row.product, row.version].filter(Boolean).join(" ") || "—"}
                            </div>
                            {row.hostname && (
                              <div className="font-mono text-[10px] text-slate-500">{row.hostname}</div>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`inline-block text-[10px] font-bold px-2 py-0.5 rounded border ${
                              row.success
                                ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                                : "bg-amber-50 text-amber-800 border-amber-200"
                            }`}>
                              {row.resolution_source}
                            </span>
                            <div className="flex flex-wrap gap-1 mt-1 font-mono text-[10px] text-slate-500">
                              {row.source_scores?.nvd?.v31 !== undefined && (
                                <span className="bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded">NVD:{row.source_scores.nvd.v31.toFixed(1)}</span>
                              )}
                              {row.source_scores?.cna?.v31 !== undefined && (
                                <span className="bg-purple-50 text-purple-700 px-1.5 py-0.5 rounded">CNA:{row.source_scores.cna.v31.toFixed(1)}</span>
                              )}
                              {row.source_scores?.adp?.v31 !== undefined && (
                                <span className="bg-teal-50 text-teal-700 px-1.5 py-0.5 rounded">ADP:{row.source_scores.adp.v31.toFixed(1)}</span>
                              )}
                              {row.source_scores?.osv?.v31 !== undefined && (
                                <span className="bg-cyan-50 text-cyan-700 px-1.5 py-0.5 rounded">OSV:{row.source_scores.osv.v31.toFixed(1)}</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            {row.cvss31 ? (
                              <div className="space-y-1">
                                <div className="flex items-center gap-1.5 font-mono">
                                  <span className="text-slate-500">{row.cvss31.baseScore.toFixed(1)}</span>
                                  <ArrowRight className="h-3 w-3 text-slate-400" />
                                  <span className="font-black text-slate-900">
                                    {(row.cvss31.adjustedScore ?? row.cvss31.baseScore).toFixed(1)}
                                  </span>
                                  <span className={`text-[10px] font-extrabold px-1.5 py-0.5 rounded-full border ${getSeverityBadgeColor(row.cvss31.adjustedSeverity || row.cvss31.baseSeverity)}`}>
                                    {row.cvss31.adjustedSeverity || row.cvss31.baseSeverity}
                                  </span>
                                </div>
                                <div className="text-[10px] font-mono text-slate-400 break-all max-w-[210px]">
                                  {row.cvss31.adjustedVectorString || row.cvss31.vectorString}
                                </div>
                              </div>
                            ) : (
                              <span className="text-slate-400 italic">N/A</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            {row.cvss40 ? (
                              <div className="space-y-1">
                                <div className="flex items-center gap-1.5 font-mono">
                                  <span className="text-slate-500">{row.cvss40.baseScore.toFixed(1)}</span>
                                  <ArrowRight className="h-3 w-3 text-slate-400" />
                                  <span className="font-black text-slate-900">
                                    {(row.cvss40.adjustedScore ?? row.cvss40.baseScore).toFixed(1)}
                                  </span>
                                  <span className={`text-[10px] font-extrabold px-1.5 py-0.5 rounded-full border ${getSeverityBadgeColor(row.cvss40.adjustedSeverity || row.cvss40.baseSeverity)}`}>
                                    {row.cvss40.adjustedSeverity || row.cvss40.baseSeverity}
                                  </span>
                                </div>
                                <div className="text-[10px] text-slate-400">
                                  {row.cvss40.sourceType}
                                </div>
                              </div>
                            ) : (
                              <span className="text-slate-400 italic">N/A</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 max-w-[260px]">
                            {row.affected_summary ? (
                              <p className="text-[11px] text-slate-700 leading-snug">{row.affected_summary}</p>
                            ) : row.error ? (
                              <p className="text-[11px] text-amber-800 leading-snug">{row.error}</p>
                            ) : (
                              <span className="text-slate-400 italic">None published</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-slate-600 text-[11px]">
                            {row.owner_email || "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Explanatory Guide Box */}
      <div className="bg-indigo-50/50 border border-indigo-100 rounded-2xl p-5 text-xs text-indigo-900 space-y-2">
        <h4 className="font-bold flex items-center gap-1.5 text-indigo-950">
          <BookOpen className="h-4 w-4 text-indigo-600" />
          How Exposure Rescoring Works (FIRST CVSS Standard)
        </h4>
        <p className="leading-relaxed text-indigo-800">
          The <strong>Common Vulnerability Scoring System (CVSS)</strong> includes an <em>Environmental Metric Group</em> designed to customize base scores to an organization's actual infrastructure. When a server is designated as <strong>Intranet (Non-Internet Facing)</strong>, an external attacker cannot reach the target over the public Internet; the vulnerability can only be exploited by someone already within the local broadcast domain or adjacent network segment. Under FIRST specifications, the <strong>Modified Attack Vector (MAV)</strong> is rescored from <code>Network (AV:N)</code> to <code>Adjacent (MAV:A)</code>, reducing the exploitability multiplier and resulting in a reduced environmental risk score.
        </p>
      </div>
    </div>
  );
}
