import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileWarning,
  Globe2,
  Lock,
  ScanSearch,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import './App.css'

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

type Finding = {
  category: string
  severity: Severity
  title: string
  description: string
  evidence: string
  remediation: string
  reference: string
}

type ScanResult = {
  success: boolean
  url: string
  status_code?: number
  findings: Finding[]
  summary: Record<Severity, number>
  total?: number
  scan_time: number
  error?: string
}

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const severityStyles: Record<Severity, string> = {
  critical: 'border-red-500 bg-red-50 text-red-900',
  high: 'border-orange-500 bg-orange-50 text-orange-900',
  medium: 'border-amber-500 bg-amber-50 text-amber-900',
  low: 'border-blue-500 bg-blue-50 text-blue-900',
  info: 'border-slate-400 bg-slate-50 text-slate-800',
}

const severityBadge: Record<Severity, string> = {
  critical: 'bg-red-600 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-500 text-white',
  low: 'bg-blue-600 text-white',
  info: 'bg-slate-600 text-white',
}

function SummaryCard({ severity, count }: { severity: Severity; count: number }) {
  return (
    <div className={`rounded-xl border p-4 shadow-sm ${severityStyles[severity]}`}>
      <div className="text-sm font-semibold uppercase tracking-wide">{severity}</div>
      <div className="mt-2 text-3xl font-bold">{count}</div>
    </div>
  )
}

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`rounded-2xl border-l-4 bg-white p-5 shadow-sm ${severityStyles[finding.severity]}`}>
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full px-3 py-1 text-xs font-bold uppercase ${severityBadge[finding.severity]}`}>
              {finding.severity}
            </span>
            <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-700">
              {finding.category}
            </span>
          </div>
          <h3 className="mt-3 text-xl font-bold text-slate-950">{finding.title}</h3>
          <p className="mt-2 text-slate-700">{finding.description}</p>
        </div>
        <a
          className="inline-flex items-center gap-2 rounded-full border border-slate-200 bg-white px-3 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50"
          href={finding.reference}
          target="_blank"
          rel="noreferrer"
        >
          PortSwigger <ExternalLink size={14} />
        </a>
      </div>
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <div className="rounded-xl bg-slate-950 p-4 text-sm text-slate-100">
          <div className="mb-2 flex items-center gap-2 font-semibold text-slate-300">
            <FileWarning size={16} /> Evidence
          </div>
          <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed">{finding.evidence}</pre>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 text-sm text-slate-700">
          <div className="mb-2 flex items-center gap-2 font-semibold text-slate-950">
            <CheckCircle2 size={16} /> Remediation
          </div>
          <p>{finding.remediation}</p>
        </div>
      </div>
    </article>
  )
}

function App() {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState<Severity | 'all'>('all')

  const filteredFindings = useMemo(() => {
    if (!result?.findings) {
      return []
    }
    if (filter === 'all') {
      return result.findings
    }
    return result.findings.filter((finding) => finding.severity === filter)
  }, [filter, result])

  async function runScan() {
    setError('')
    setResult(null)
    setLoading(true)

    try {
      const response = await fetch(`${API_URL}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      })
      const data = (await response.json()) as ScanResult & { detail?: string }

      if (!response.ok || !data.success) {
        setError(data.detail || data.error || 'Scan gagal. Periksa URL dan koneksi target.')
        return
      }

      setResult(data)
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : 'Backend scanner tidak dapat dihubungi.')
    } finally {
      setLoading(false)
    }
  }

  function submitScan(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!url.trim()) {
      setError('Masukkan URL target yang Anda miliki atau punya izin untuk dites.')
      return
    }
    void runScan()
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <section className="mx-auto flex w-full max-w-6xl flex-col gap-10 px-6 py-10 lg:px-8">
        <header className="grid gap-8 lg:grid-cols-2 lg:items-center">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-400 bg-cyan-950 px-4 py-2 text-sm font-semibold text-cyan-100">
              <Shield size={18} /> Local passive scanner
            </div>
            <h1 className="mt-6 text-4xl font-black tracking-tight text-white md:text-6xl">
              Web Vulnerability Scanner Lokal
            </h1>
            <p className="mt-5 text-lg leading-8 text-slate-300">
              Paste URL target yang Anda punya izin untuk test. Scanner menjalankan pemeriksaan pasif berbasis PortSwigger Web Security Academy: security headers, TLS, cookie flags, CORS, form insecure, mixed content, dan information disclosure.
            </p>
            <div className="mt-6 rounded-2xl border border-amber-400 bg-amber-950 p-4 text-amber-100">
              <div className="flex gap-3">
                <AlertTriangle className="mt-1 shrink-0" size={20} />
                <p>
                  Gunakan hanya untuk aset sendiri atau yang Anda punya izin tertulis. Tool ini tidak melakukan eksploitasi, brute-force, credential harvesting, atau fuzzing agresif.
                </p>
              </div>
            </div>
          </div>

          <form onSubmit={submitScan} className="rounded-3xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <label className="text-sm font-bold uppercase tracking-wide text-slate-300" htmlFor="target-url">
              Target URL
            </label>
            <div className="mt-3 flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe2 className="absolute left-4 top-4 text-slate-400" size={20} />
                <input
                  id="target-url"
                  className="w-full rounded-2xl border border-slate-700 bg-slate-950 py-4 pl-12 pr-4 text-white outline-none ring-cyan-400 placeholder:text-slate-500 focus:ring-2"
                  placeholder="https://example.com"
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                />
              </div>
              <button
                className="inline-flex items-center justify-center gap-2 rounded-2xl bg-cyan-400 px-6 py-4 font-black text-slate-950 shadow-lg hover:bg-cyan-300 disabled:cursor-not-allowed disabled:bg-slate-600 disabled:text-slate-300"
                disabled={loading}
                type="submit"
              >
                {loading ? <Clock className="animate-spin" size={20} /> : <ScanSearch size={20} />}
                {loading ? 'Scanning...' : 'Scan'}
              </button>
            </div>
            {error ? (
              <div className="mt-4 rounded-xl border border-red-500 bg-red-950 p-4 text-red-100">
                {error}
              </div>
            ) : null}
            <div className="mt-6 grid gap-3 text-sm text-slate-300 sm:grid-cols-3">
              <div className="rounded-xl bg-slate-950 p-3"><Lock size={18} /> TLS & HSTS</div>
              <div className="rounded-xl bg-slate-950 p-3"><ShieldAlert size={18} /> XSS/CSP/CORS</div>
              <div className="rounded-xl bg-slate-950 p-3"><FileWarning size={18} /> Disclosure</div>
            </div>
          </form>
        </header>

        {result ? (
          <section className="rounded-3xl bg-white p-6 text-slate-950 shadow-2xl">
            <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <h2 className="text-2xl font-black">Hasil Scan</h2>
                <p className="mt-1 break-words text-slate-600">
                  {result.url} {result.status_code ? `• HTTP ${result.status_code}` : ''} • {result.scan_time}s
                </p>
              </div>
              <div className="rounded-full bg-slate-950 px-5 py-3 text-sm font-bold text-white">
                {result.total ?? result.findings.length} findings
              </div>
            </div>

            <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {severities.map((severity) => (
                <SummaryCard key={severity} severity={severity} count={result.summary[severity] ?? 0} />
              ))}
            </div>

            <div className="mt-6 flex flex-wrap gap-2">
              <button
                className={`rounded-full px-4 py-2 text-sm font-bold ${filter === 'all' ? 'bg-slate-950 text-white' : 'bg-slate-100 text-slate-700'}`}
                onClick={() => setFilter('all')}
              >
                All
              </button>
              {severities.map((severity) => (
                <button
                  key={severity}
                  className={`rounded-full px-4 py-2 text-sm font-bold ${filter === severity ? severityBadge[severity] : 'bg-slate-100 text-slate-700'}`}
                  onClick={() => setFilter(severity)}
                >
                  {severity}
                </button>
              ))}
            </div>

            <div className="mt-6 space-y-4">
              {filteredFindings.length ? (
                filteredFindings.map((finding, index) => <FindingCard key={`${finding.title}-${index}`} finding={finding} />)
              ) : (
                <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-6 text-emerald-900">
                  Tidak ada finding untuk filter ini.
                </div>
              )}
            </div>
          </section>
        ) : null}
      </section>
    </main>
  )
}

export default App
