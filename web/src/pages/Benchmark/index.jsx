import React, { useEffect, useMemo, useRef, useState } from 'react'
import ExitButton from '../../components/ExitButton'
import apiErr from '../../errmsg'
import '../User/styles.css'
import './styles.css'

// 案例名称统一格式（中英文一致）：BBS（BLS12-381）、RSA（N=xxxxBit）、CL（N=xxxxBit）、Schnorr（P-256）
const CASES = [
  { id: 'bbs-381', name: 'BBS（BLS12-381）', subZh: '約126-128位安全', subEn: '≈126-128 bit security' },
  { id: 'rsa-2048', name: 'RSA（N=2048Bit）', subZh: '約112位安全', subEn: '≈112 bit security' },
  { id: 'rsa-3072', name: 'RSA（N=3072Bit）', subZh: '約128位安全', subEn: '≈128 bit security' },
  { id: 'cl-2048', name: 'CL（N=2048Bit）', subZh: '約112位安全', subEn: '≈112 bit security' },
  { id: 'cl-3072', name: 'CL（N=3072Bit）', subZh: '約128位安全', subEn: '≈128 bit security' },
  { id: 'sch-p256', name: 'Schnorr（P-256）', subZh: '約128位安全', subEn: '≈128 bit security' },
]

const ZH = {
  title: '四方案對比基準測試',
  casesTitle: '選擇案例',
  quick128: '快捷設定 · 128位同級四案例',
  quickAll: '快捷設定 · 全部六案例',
  lLabel: '使用次數上限 L · 多值以逗號分隔',
  samplesLabel: '每階段採樣次數',
  keygenLabel: '金鑰生成採樣次數',
  warmupLabel: '預熱次數',
  run: '執行基準測試',
  running: '執行中',
  btnStop: '停止',
  stoppedText: '測試已停止',
  runFailed: '啟動失敗',
  progress: '進度',
  stageNow: '目前階段',
  profileLabel: '構建',
  cpuLabel: 'CPU',
  coresLabel: '核心數',
  memLabel: '記憶體',
  elapsedLabel: '總耗時',
  rustLabel: 'Rust 版本',
  paramsLabel: '參數',
  metaTitle: '環境與參數',
  stageHead: '階段',
  groupHead: '分組',
  tableTitle: '基準結果表 · 按階段比較 · 耗時與理論空間同格顯示',
  runsTitle: '運行記錄 · 點擊切換查看，× 可移除',
  fluctuation: '提示：多次運行之間存在正常數據波動，受 CPU 頻率、快取與系統負載影響；建議對同一設定執行多次再比較。',
  addHint: '* 為說明提示 · 滑鼠停留即可查看',
  updateTitle: '參數與現有結果相同，本次將更新該參數組的結果',
  updateDesc: '只覆蓋該參數組的結果，其它參數組的運行全部保留。多次運行存在數據波動，建議同設定多跑幾次再比較。',
  btnUpdate: '更新該參數組結果',
  diffTitle: '本次參數與現有結果不同，將新增為一次新的運行',
  diffDesc: '原有各次運行全部保留，可於運行記錄中切換查看。多次運行存在數據波動。',
  btnAppend: '新增運行',
  btnCancel: '取消',
  runSuffix: '案例',
  exportCsv: '匯出 CSV',
  exportJson: '匯出 JSON',
  noResult: '尚未執行 · 請先執行基準測試',
  debugWarn: '警告 · 後端為 debug 構建，結果不具可比性，請以 cargo run --release 啟動',
  hint: '執行將佔用後端 CPU 數分鐘，請確保後端以 release 啟動',
  rejectedTrue: '已拒絶',
  rejectedFalse: '未拒絶 · 揭露',
}

const EN = {
  title: 'Benchmark of Four Schemes',
  casesTitle: 'Select cases',
  quick128: 'Quick · 128-bit four cases',
  quickAll: 'Quick · all six cases',
  lLabel: 'Usage limit L · comma separated, multi allowed',
  samplesLabel: 'Samples per stage',
  keygenLabel: 'Keygen samples',
  warmupLabel: 'Warmup runs',
  run: 'Run benchmark',
  running: 'Running',
  btnStop: 'Stop',
  stoppedText: 'Benchmark stopped',
  runFailed: 'Failed to start',
  progress: 'Progress',
  stageNow: 'Stage',
  profileLabel: 'Build',
  cpuLabel: 'CPU',
  coresLabel: 'Cores',
  memLabel: 'Memory',
  elapsedLabel: 'Elapsed',
  rustLabel: 'Rust',
  paramsLabel: 'Params',
  metaTitle: 'Environment & params',
  stageHead: 'Stage',
  groupHead: 'Group',
  tableTitle: 'Results by stage · time and theoretical space in one cell',
  runsTitle: 'Runs · click to view, × to remove',
  fluctuation: 'Note: some variance between runs is expected (CPU frequency, caches, system load); run the same settings multiple times before comparing.',
  addHint: '* marks hover tooltips',
  updateTitle: 'Same parameters as an existing result; this run will update that parameter group',
  updateDesc: 'Only that parameter group is replaced; all other groups are kept. Some variance between runs is expected, so repeat the same settings several times.',
  btnUpdate: 'Update this group',
  diffTitle: 'Parameters differ from existing results; this will be added as a new run',
  diffDesc: 'All previous runs are kept and switchable above. Some variance between runs is expected.',
  btnAppend: 'Append run',
  btnCancel: 'Cancel',
  runSuffix: 'cases',
  exportCsv: 'Export CSV',
  exportJson: 'Export JSON',
  noResult: 'No result yet · run first',
  debugWarn: 'Warning · backend is a debug build; results are NOT comparable. Start with cargo run --release.',
  hint: 'Runs heavy CPU workload for minutes; make sure backend runs in release',
  rejectedTrue: 'rejected',
  rejectedFalse: 'not rejected · disclosed',
}

const ZH_STAGES = {
  keygen: '一次性金鑰生成',
  issue_request: '使用者發行請求',
  issue_response: '發行者簽發回應',
  issue_update: '去盲',
  show: '單次出示',
  verify: '單次驗證',
  forge: '負例 · 偽造篡改',
  replay: '負例 · 重放',
  over_limit: '負例 · 越界使用',
  pk: '公鑰',
  sk: '私鑰',
  user_sk: '使用者私鑰',
}

const EN_STAGES = {
  keygen: 'keygen',
  issue_request: 'request',
  issue_response: 'response',
  issue_update: 'unblind',
  show: 'show',
  verify: 'verify',
  forge: 'negative · forge',
  replay: 'negative · replay',
  over_limit: 'negative · over-limit',
  pk: 'public key',
  sk: 'secret key',
  user_sk: 'user secret key',
}

// 阶段分组：签发流程三个步骤归 registration，出示/验证归 authorization
const GROUP_UI = {
  zh: { registration: '註冊', authorization: '授權' },
  en: { registration: 'registration', authorization: 'authorization' },
}

const ART_NOTES = {
  zh: {
    pk: '公鑰理論空間：所含元素位寬總和',
    sk: '私鑰理論空間：私鑰元素位寬總和',
    user_sk: '使用者私鑰理論空間；RSA 與 Schnorr 無真正使用者私鑰',
    issue_request: '發行請求理論空間：請求所含元素位寬總和；RSA 與 Schnorr 與 L 線性相關',
    issue_response: '簽發回應理論空間：回應所含元素位寬總和；RSA 與 Schnorr 與 L 線性相關',
    credential: '憑證理論空間：使用者留存內容；RSA 與 Schnorr 與 L 線性相關',
    show: '單次出示理論空間：出示內容的元素位寬總和',
  },
  en: {
    pk: 'Theoretical space of public key: sum of element byte widths',
    sk: 'Theoretical space of secret key: sum of element byte widths',
    user_sk: 'Theoretical space of user secret key; RSA and Schnorr have none',
    issue_request: 'Theoretical space of issue request; linear in L for RSA and Schnorr',
    issue_response: 'Theoretical space of issue response; linear in L for RSA and Schnorr',
    credential: 'Theoretical space of the stored credential; linear in L for RSA and Schnorr',
    show: 'Theoretical space of a single show',
  },
}

const NEG_NOTES = {
  zh: {
    forge: '把一份合法出示的數值篡改後再驗證，應被判定為偽造而拒絶',
    replay: '同一份出示在標籤池中第二次驗證，應被判定為重放而拒絶',
    over_limit: '出示次數超過上限 L 時，使用者端檢查即應拒絶',
  },
  en: {
    forge: 'Tamper with a valid show then verify; it must be rejected as forgery',
    replay: 'Verifying the same show twice must be rejected as replay by the tag pool',
    over_limit: 'Showing beyond the usage limit L must be rejected at the user side',
  },
}

const SHOW_LOOKUP_NOTE = {
  zh: '直接出示：RSA 與 Schnorr 的出示僅從已存憑證查表回傳，無密碼學計算，故耗時近零',
  en: 'Direct show: RSA and Schnorr only look up a stored item, no cryptography, hence ~0 ms',
}

// 说明：仅 unblind 一行不展示“理论长度”（去盲不改变存储结构，长度无意义），
// request/response 保留长度；show 行保留单次出示空间。负例与密钥行不分组。
const ROW_SPECS = [
  { key: 'keygen', time: 'keygen', part: 'keygen' },
  { key: 'issue_request', time: 'issue_request', space: 'issue_request', group: 'registration', part: 'registration' },
  { key: 'issue_response', time: 'issue_response', space: 'issue_response', group: 'registration', part: 'registration' },
  { key: 'issue_update', time: 'issue_update', group: 'registration', part: 'registration' },
  { key: 'show', time: 'show', space: 'show', group: 'authorization', part: 'authorization' },
  { key: 'verify', time: 'verify', group: 'authorization', part: 'authorization' },
  { key: 'forge', neg: 'forge', part: 'negative' },
  { key: 'replay', neg: 'replay', part: 'negative' },
  { key: 'over_limit', neg: 'over_limit', part: 'negative' },
  { key: 'pk', space: 'pk', part: 'keys' },
  { key: 'sk', space: 'sk', part: 'keys' },
  { key: 'user_sk', space: 'user_sk', part: 'keys' },
]

const fmt3 = (x) => (x === null || x === undefined || !Number.isFinite(x) ? '—' : Number(x).toFixed(3))
let runSeq = 0

const SKEY = 'webcrypto_bench_v1'

function loadSaved() {
  try {
    return JSON.parse(window.sessionStorage.getItem(SKEY)) || {}
  } catch (e) {
    return {}
  }
}

function saveState(next) {
  try {
    window.sessionStorage.setItem(SKEY, JSON.stringify(next))
  } catch (e) { /* 配额/隐私模式等失败时静默忽略 */ }
}

const requestKey = (req) => JSON.stringify({
  cases: [...req.cases].sort(),
  l_values: [...req.l_values].sort((a, b) => a - b),
  samples: req.samples,
  keygen_samples: req.keygen_samples,
  warmup: req.warmup,
})

export default function Benchmark() {
  const saved = useMemo(loadSaved, [])
  const [lang, setLang] = useState(() => saved.lang || 'en') // en default
  const T = lang === 'zh' ? ZH : EN
  const STAGE_UI = lang === 'zh' ? ZH_STAGES : EN_STAGES
  const ARTNOTE = ART_NOTES[lang]
  const NEGNOTE = NEG_NOTES[lang]

  const [systemInfo, setSystemInfo] = useState(null)
  const [sel, setSel] = useState(() => {
    const base = { 'bbs-381': true, 'rsa-3072': true, 'cl-3072': true, 'sch-p256': true }
    if (saved.sel && typeof saved.sel === 'object') { Object.assign(base, saved.sel) }
    return base
  })
  const [lText, setLText] = useState(() => (saved.lText === undefined ? '5' : String(saved.lText)))
  const [samples, setSamples] = useState(() => (Number.isFinite(saved.samples) ? saved.samples : 20))
  const [keygenSamples, setKeygenSamples] = useState(() => (Number.isFinite(saved.keygen_samples) ? saved.keygen_samples : 20))
  const [warmup, setWarmup] = useState(() => (Number.isFinite(saved.warmup) ? saved.warmup : 3))
  const [runState, setRunState] = useState('idle')
  const [progress, setProgress] = useState(null)
  const [errMsg, setErrMsg] = useState('')
  const [runs, setRuns] = useState(() => (Array.isArray(saved.runs) ? saved.runs : []))
  const [activeKey, setActiveKey] = useState(() => saved.activeKey || null)
  const [dialog, setDialog] = useState(null) // { type:'update'|'append', key?, req }
  const pendingKeyRef = useRef(null)
  const pollTimer = useRef(null)

  // 持久化：刷新页面保留已显示的结果与表单；关闭浏览器(sessionStorage 随标签页关闭清除)后为空
  useEffect(() => {
    saveState({
      lang,
      sel,
      lText,
      samples,
      keygen_samples: keygenSamples,
      warmup,
      runs,
      activeKey,
    })
  }, [lang, sel, lText, samples, keygenSamples, warmup, runs, activeKey])

  useEffect(() => {
    let alive = true
    // 刷新后延续运行编号
    runSeq = Math.max(runSeq, Array.isArray(saved.runs) ? saved.runs.length : 0)
    fetch('/api/test/system/info')
      .then((r) => r.json())
      .then((b) => alive && b?.code === 0 && setSystemInfo(b.data))
      .catch(() => {})
    // 刷新/重新进入页面：停止可能仍在运行的后端基准任务
    fetch('/api/test/bench/cancel', { method: 'POST' }).catch(() => {})
    return () => { alive = false }
  }, [])

  const stopRun = async () => {
    try {
      await fetch('/api/test/bench/cancel', { method: 'POST' })
    } catch (e) { /* 忽略：轮询会反映最终状态 */ }
  }

  useEffect(() => () => { if (pollTimer.current) clearInterval(pollTimer.current) }, [])

  const activeRun = runs.find((r) => r.key === activeKey) || null
  const result = activeRun ? activeRun.data : null

  const buildRequest = () => {
    const cases = CASES.filter((c) => sel[c.id]).map((c) => c.id)
    if (cases.length === 0) { setErrMsg(T.casesTitle); return null }
    const l_values = lText.split(/[,，\s]+/).map((s) => parseInt(s, 10)).filter((n) => Number.isInteger(n) && n >= 1 && n <= 5000)
    if (l_values.length === 0) { setErrMsg(T.lLabel); return null }
    return { cases, l_values, samples, keygen_samples: keygenSamples, warmup }
  }

  const onRunClick = () => {
    setErrMsg('')
    const req = buildRequest()
    if (!req) return
    if (runState === 'running') return
    const key = requestKey(req)
    const existing = runs.find((r) => r.key === key)
    if (existing) setDialog({ type: 'update', key, req })
    else if (runs.length > 0) setDialog({ type: 'append', req })
    else startRequest(req)
  }

  const startRequest = async (req) => {
    pendingKeyRef.current = requestKey(req)
    setDialog(null)
    try {
      const res = await fetch('/api/test/bench/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(req),
      })
      const body = await res.json()
      if (body?.code !== 0) throw new Error(apiErr(body?.message, lang) || T.runFailed)
      setRunState('running')
      setProgress(body.data)
      pollTimer.current = setInterval(poll, 1000)
    } catch (e) {
      pendingKeyRef.current = null
      setRunState('error')
      setErrMsg(String(e.message || e))
    }
  }

  const poll = async () => {
    try {
      const res = await fetch('/api/test/bench/progress')
      const body = await res.json()
      if (body?.code !== 0 || !body.data) return
      const p = body.data
      setProgress(p)
      if (!p.running) {
        clearInterval(pollTimer.current)
        pollTimer.current = null
        const rres = await fetch('/api/test/bench/result')
        const rbody = await rres.json()
        if (rbody?.code === 0 && rbody.data) {
          const data = rbody.data
          const key = pendingKeyRef.current
          pendingKeyRef.current = null
          runSeq += 1
          const ts = new Date()
          const label = `#${runSeq} · ${data.meta.cases.length} ${T.runSuffix} · L=${data.meta.l_values.join(',')} · ${String(ts.getHours()).padStart(2, '0')}:${String(ts.getMinutes()).padStart(2, '0')}:${String(ts.getSeconds()).padStart(2, '0')}`
          const entry = { key, label, data }
          setRuns((prev) => {
            const i = prev.findIndex((r) => r.key === key)
            if (i >= 0) {
              const copy = prev.slice()
              copy[i] = entry
              return copy
            }
            return [...prev, entry]
          })
          setActiveKey(key)
          setRunState('done')
        } else {
          // 无结果（例如被用户停止/刷新取消）：不发布部分结果
          setRunState('error')
          const msg = (p && p.last_error) || ''
          setErrMsg(msg.toLowerCase().includes('cancel') ? T.stoppedText : (apiErr(msg, lang) || T.runFailed))
        }
      }
    } catch (e) {
      clearInterval(pollTimer.current)
      pollTimer.current = null
      pendingKeyRef.current = null
      setRunState('error')
      setErrMsg(String(e.message || e))
    }
  }

  const setQuick = (ids) => {
    const next = {}
    CASES.forEach((c) => { next[c.id] = ids.includes(c.id) })
    setSel(next)
  }

  const perCase = useMemo(() => {
    if (!result) return {}
    const map = {}
    for (const c of result.results) {
      const spaces = {}
      for (const s of c.sizes || []) spaces[s.artifact] = s
      const negs = {}
      for (const n of c.negatives || []) negs[n.name] = n
      map[c.id] = { label: c.label, phases: c, spaces, negs }
    }
    return map
  }, [result])

  const cells = useMemo(() => {
    if (!result || Object.keys(perCase).length === 0) return []
    return ROW_SPECS.map((spec) => {
      const rowCells = []
      for (const c of result.results) {
        const rec = perCase[c.id]
        if (!rec) continue
        const cell = { time: null, space: null, spaceNote: null, rejected: null, note: null, showLookup: false, isNeg: false }
        if (spec.time) {
          const st = rec.phases[spec.time]
          if (st) {
            cell.time = st.mean_ms
            if (spec.time === 'show' && st.mean_ms !== null && st.mean_ms < 0.01) cell.showLookup = true
          }
        }
        if (spec.neg) {
          const n = rec.negs[spec.neg]
          // 负例行：单元格只展示「已拒絶」；耗时仅在导出(CSV/JSON)与接口数据中保留
          if (n) { cell.rejected = n.rejected; cell.time = n.stats.mean_ms; cell.note = NEGNOTE[spec.neg]; cell.isNeg = true }
        }
        if (spec.space) {
          const s = rec.spaces[spec.space]
          if (s) { cell.space = s.theoretical; cell.spaceNote = ARTNOTE[spec.space] }
        }
        rowCells.push(cell)
      }
      return { key: spec.key, cells: rowCells }
    })
  }, [result, perCase, ARTNOTE, NEGNOTE])

  const caseName = (id, fallback) => (CASES.find((x) => x.id === id) || { name: fallback }).name

  // 分区：keygen / registration / authorization / negative / keys 五部分，
  // 每部分内部不做跨行合并（组名写在首行左列），部分之间用加粗横线分隔。
  const tableRows = useMemo(() => {
    const out = []
    let lastGroup = null
    for (const spec of ROW_SPECS) {
      const rowCells = cells.find((r) => r.key === spec.key)
      if (!rowCells) continue
      const g = spec.group || null
      const labelOnRow = g !== null && g !== lastGroup
      if (g) lastGroup = g
      out.push({ key: spec.key, cells: rowCells.cells, label: labelOnRow ? g : null, part: spec.part })
    }
    return out
  }, [cells])

  const exportCSV = () => {
    if (!result) return
    const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s }
    const header = ['case', 'stage', 'mean_ms', 'space_bytes', 'rejected', 'note']
    const lines = [header.join(',')]
    for (const row of cells) {
      for (const c of result.results) {
        const cell = row.cells.find((_, idx) => result.results[idx].id === c.id)
        if (!cell) continue
        lines.push([
          caseName(c.id, c.label), row.key,
          cell.time === null ? '' : cell.time.toFixed(3),
          cell.space === null ? '' : String(cell.space),
          cell.rejected === null ? '' : String(cell.rejected),
          cell.spaceNote || cell.note || '',
        ].map(esc).join(','))
      }
    }
    downloadBlob('\uFEFF' + lines.join('\r\n'), 'bench_' + Date.now() + '.csv', 'text/csv;charset=utf-8')
  }

  const exportJSON = () => {
    if (!result) return
    const stripped = JSON.parse(JSON.stringify(result, (k, v) => (k === 'actual_json' ? undefined : v)))
    downloadBlob(JSON.stringify(stripped, null, 2), 'bench_' + Date.now() + '.json', 'application/json')
  }

  const downloadBlob = (content, name, type) => {
    const blob = new Blob([content], { type })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  const removeRun = (key) => {
    const keep = runs.filter((r) => r.key !== key)
    setRuns(keep)
    if (activeKey === key) setActiveKey(keep.length ? keep[keep.length - 1].key : null)
  }

  const percent = progress && progress.total ? Math.round((progress.done / progress.total) * 100) : 0
  const isDebug = systemInfo && systemInfo.profile === 'debug'
  const caseCols = result ? result.results.map((c) => caseName(c.id, c.label)) : []
  // 后端阶段进度串以简体拼接（如 `bbs-381 L=5 运行中`）：界面按当前语言展示
  const stageRaw = String(progress?.stage || '')
  const stageText = stageRaw.replace(/\s*運行中$|\s*运行中$/, '')
    + (/(運行中|运行中)$/.test(stageRaw) ? ` ${T.running}` : '')

  return (
    <div className="bench-page">
      <header className="bench-header">
        <div className="bench-header-left"><div className="bench-title">{T.title}</div></div>
        <div className="bench-header-right">
          <span className="bench-lang">
            <button className={lang === 'zh' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('zh')}>繁體中文</button>
            <button className={lang === 'en' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('en')}>English</button>
          </span>
          <ExitButton hideAccount lang={lang} />
        </div>
      </header>

      {isDebug && <div className="bench-warn">{T.debugWarn}</div>}
      <div className="bench-warn bench-hint">{T.hint}</div>

      <section className="bench-card">
        <div className="bench-card-title">{T.casesTitle}</div>
        <div className="bench-case-grid">
          {CASES.map((c) => (
            <label key={c.id} className={`bench-case ${sel[c.id] ? 'checked' : ''}`}>
              <input type="checkbox" checked={!!sel[c.id]} onChange={(e) => setSel((p) => ({ ...p, [c.id]: e.target.checked }))} />
              <span className="bench-case-name">{c.name}</span>
              <span className="bench-case-sub">{lang === 'zh' ? c.subZh : c.subEn}</span>
            </label>
          ))}
        </div>
        <div className="bench-op-row">
          <button className="btn" onClick={() => setQuick(['bbs-381', 'rsa-3072', 'cl-3072', 'sch-p256'])}>{T.quick128}</button>
          <button className="btn" onClick={() => setQuick(['bbs-381', 'rsa-2048', 'rsa-3072', 'cl-2048', 'cl-3072', 'sch-p256'])}>{T.quickAll}</button>
        </div>
      </section>

      <section className="bench-card">
        <div className="bench-form">
          <label className="bench-field bench-field-wide">
            <span>{T.lLabel}</span>
            <input value={lText} onChange={(e) => setLText(e.target.value)} />
          </label>
          <label className="bench-field">
            <span>{T.samplesLabel}</span>
            <input type="number" min="1" max="5000" value={samples} onChange={(e) => setSamples(parseInt(e.target.value || '1', 10))} />
          </label>
          <label className="bench-field">
            <span>{T.keygenLabel}</span>
            <input type="number" min="1" max="200" value={keygenSamples} onChange={(e) => setKeygenSamples(parseInt(e.target.value || '1', 10))} />
          </label>
          <label className="bench-field">
            <span>{T.warmupLabel}</span>
            <input type="number" min="1" max="20" value={warmup} onChange={(e) => setWarmup(parseInt(e.target.value || '1', 10))} />
          </label>
          <button className="btn btn-primary" disabled={runState === 'running'} onClick={onRunClick}>
            {runState === 'running' ? T.running : T.run}
          </button>
          {runState === 'running' && <button className="btn btn-danger" onClick={stopRun}>{T.btnStop}</button>}
        </div>
        {errMsg && <div className="bench-error">{errMsg}</div>}
        {runState === 'running' && progress && (
          <div className="bench-progress">
            <div className="bench-progress-text">{T.stageNow}: {stageText || progress.stage} · {T.progress}: {progress.done}/{progress.total} ({percent}%)</div>
            <div className="bench-bar"><div className="bench-bar-inner" style={{ width: percent + '%' }} /></div>
          </div>
        )}
      </section>

      {dialog && (
        <div className="bench-modal-mask" onClick={() => setDialog(null)}>
          <div className="bench-modal" onClick={(e) => e.stopPropagation()}>
            <div className="bench-modal-title">{dialog.type === 'update' ? T.updateTitle : T.diffTitle}</div>
            <div className="bench-modal-desc">{dialog.type === 'update' ? T.updateDesc : T.diffDesc}</div>
            <div className="bench-op-row">
              <button className="btn btn-primary" onClick={() => startRequest(dialog.req)}>
                {dialog.type === 'update' ? T.btnUpdate : T.btnAppend}
              </button>
              <button className="btn" onClick={() => setDialog(null)}>{T.btnCancel}</button>
            </div>
          </div>
        </div>
      )}

      {result && (
        <>
          <section className="bench-card">
            <div className="bench-card-title">{T.metaTitle}</div>
            <div className="bench-meta">
              <span>{T.profileLabel}: <b className={result.meta.profile === 'debug' ? 'red' : 'green'}>{result.meta.profile}</b></span>
              <span>{T.rustLabel}: {result.meta.rustc_version || systemInfo?.rustc_version || '-'}</span>
              <span>{T.cpuLabel}: {result.meta.cpu_brand || '-'}</span>
              <span>{T.coresLabel}: {result.meta.physical_cores ?? '-'}</span>
              <span>{T.memLabel}: {fmt3(result.meta.total_memory_bytes / 1073741824)} GB</span>
              <span>{T.elapsedLabel}: {fmt3(result.elapsed_ms / 1000)} s</span>
              <span>{T.paramsLabel}: {T.samplesLabel}={result.meta.samples}, {T.keygenLabel}={result.meta.keygen_samples}, {T.warmupLabel}={result.meta.warmup}, L={result.meta.l_values.join(',')}</span>
            </div>
            <div className="bench-actions">
              <button className="btn" onClick={exportCSV}>{T.exportCsv}</button>
              <button className="btn" onClick={exportJSON}>{T.exportJson}</button>
            </div>
          </section>

          {runs.length > 1 && (
            <section className="bench-card">
              <div className="bench-card-title">{T.runsTitle}</div>
              <div className="bench-chips">
                {runs.map((r) => (
                  <span key={r.key} className={`bench-chip ${r.key === activeKey ? 'active' : ''}`} onClick={() => setActiveKey(r.key)}>
                    {r.label}
                    <button className="bench-chip-x" onClick={(e) => { e.stopPropagation(); removeRun(r.key) }}>×</button>
                  </span>
                ))}
              </div>
              <div className="bench-fluctuation">{T.fluctuation}</div>
            </section>
          )}

          <section className="bench-card">
            <div className="bench-card-title">{T.tableTitle}</div>
            <div className="bench-table-wrap">
              <table className="simple-table bench-table">
                <thead>
                  <tr>
                    <th className="bench-group-head" />
                    <th>{T.stageHead}</th>
                    {caseCols.map((name, i) => <th key={i}>{name}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {tableRows.map((row, ri) => {
                    const next = tableRows[ri + 1]
                    const lineCls = next && next.part !== row.part ? 'bench-part-line' : ''
                    return (
                      <tr key={row.key} className={lineCls}>
                        <td className="bench-left-group">{row.label ? (GROUP_UI[lang]?.[row.label] || row.label) : ''}</td>
                        <td>{STAGE_UI[row.key] || row.key}</td>
                        {row.cells.map((cell, ci) => (
                          <td key={ci} className="bench-cell">
                            {cell.time !== null && !cell.isNeg && (
                              <div className="bench-cell-line">
                                {fmt3(cell.time)} ms
                                {cell.showLookup && <span className="bench-star" title={SHOW_LOOKUP_NOTE[lang]}>*</span>}
                                {cell.note && !cell.showLookup && <span className="bench-star" title={cell.note}>*</span>}
                              </div>
                            )}
                            {cell.rejected !== null && (
                              <div className="bench-cell-line bench-reject">
                                {cell.rejected ? T.rejectedTrue : T.rejectedFalse}
                                {cell.note && <span className="bench-star" title={cell.note}>*</span>}
                              </div>
                            )}
                            {cell.space !== null && (
                              <div className="bench-cell-line">
                                {cell.space} B
                                <span className="bench-star" title={cell.spaceNote}>*</span>
                              </div>
                            )}
                            {cell.time === null && cell.space === null && cell.rejected === null && <span className="bench-muted">—</span>}
                          </td>
                        ))}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <div className="bench-table-note">{T.addHint}</div>
          </section>
        </>
      )}
      {!result && runState !== 'running' && <div className="bench-empty">{T.noResult}</div>}
    </div>
  )
}
