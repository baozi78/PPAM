import ExitButton from '../../components/ExitButton'
import { useAuth } from '../../store/auth'
import apiErr from '../../errmsg'
import { DATA_CHANNEL_NAME } from '../../datachannel'
import '../User/styles.css'
import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'

const dict = {
  zh: {
    title: '伺服器',
    statusTable: '狀態表格',
    count: 'Token 數量',
    type: 'Token 類型',
    status: '狀態',
    time: '時間',
    duration: '耗時(ms)',
    durationNote: '耗時為伺服器為該筆發行/驗證事件記錄的處理耗時（毫秒），非基準測試；真實時間對比請以「基準測試」頁為準。',
    refresh: '重新整理',
    allLogout: '註銷全部用戶與伺服器',
    allLogoutConfirm: '確定要註銷全部用戶與伺服器？將清空所有使用者與伺服器事件、已用標籤；帳本流水匿名保留；固定測試密鑰保留。僅為測試使用！',
    resetFailed: '操作失敗',
    networkError: '網路錯誤',
    failedLoadStatus: '載入狀態失敗',
    failedLoadEvents: '載入事件失敗'
  },
  en: {
    title: 'Server',
    statusTable: 'Status Table',
    count: 'Token Count',
    type: 'Token Type',
    status: 'Status',
    time: 'Time',
    duration: 'Duration (ms)',
    durationNote: 'Duration is the processing time the server recorded for that issue/verify event (ms), not a benchmark; for real timing comparisons use the Benchmark page.',
    refresh: 'Refresh',
    allLogout: 'Logout All Users & Server',
    allLogoutConfirm: 'Logout all users and the server? This clears every user, server events and the used-tag pool; the ledger stays anonymized; fixed test keys are kept. For testing only!',
    resetFailed: 'Operation failed',
    networkError: 'Network error',
    failedLoadStatus: 'Failed to load status',
    failedLoadEvents: 'Failed to load events'
  }
}

export default function Server() {
  const [lang, setLang] = useState('en') // en default
  const tr = (key) => dict[lang][key]
  const navigate = useNavigate()
  const { logout } = useAuth()

  const [status, setStatus] = useState(null)
  const [events, setEvents] = useState([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(false)

  // showLoading=true：手动刷新（显示按钮 loading / 错误提示）；
  // showLoading=false：静默自动刷新（跨窗口通知 / 定时轮询 / 页面重新可见），失败不打扰
  const refresh = async (showLoading = false) => {
    if (showLoading) { setErr(''); setLoading(true) }
    try {
      const [resStatus, resEvents] = await Promise.all([
        fetch('/api/server/status'),
        fetch('/api/server/events'),
      ])
      const bodyStatus = await resStatus.json()
      const bodyEvents = await resEvents.json()
      if (bodyStatus?.code === 0) setStatus(bodyStatus.data || null)
      else if (showLoading) setErr(apiErr(bodyStatus?.message, lang) || tr('failedLoadStatus'))
      if (bodyEvents?.code === 0) setEvents(Array.isArray(bodyEvents.data) ? bodyEvents.data : [])
      else if (showLoading) setErr(apiErr(bodyEvents?.message, lang) || tr('failedLoadEvents'))
    } catch (e) {
      if (showLoading) setErr(tr('networkError'))
    } finally {
      if (showLoading) setLoading(false)
    }
  }
  const refreshRef = useRef(null)
  refreshRef.current = refresh

  useEffect(() => {
    refresh(true)
    // 跨窗口即时刷新：另一个窗口（用户页等）操作成功后广播，本页立即重新拉取
    const bc = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel(DATA_CHANNEL_NAME) : null
    if (bc) { bc.onmessage = () => { refreshRef.current(false) } }
    // 兜底：页面可见时每 5 秒静默轮询（覆盖不同浏览器等无广播通道场景）
    const iv = setInterval(() => {
      if (document.visibilityState === 'visible') refreshRef.current(false)
    }, 5000)
    // 切回本页时立即刷新一次
    const onVis = () => { if (document.visibilityState === 'visible') refreshRef.current(false) }
    document.addEventListener('visibilitychange', onVis)
    return () => {
      clearInterval(iv)
      document.removeEventListener('visibilitychange', onVis)
      if (bc) bc.close()
    }
  }, [])

  const onLogout = async (scope) => {
    const msg = scope === 'all' ? tr('allLogoutConfirm') : tr('serverLogoutConfirm')
    const ok = window.confirm(msg)
    if (!ok) return
    try {
      const res = await fetch('/api/server/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope }),
      })
      const body = await res.json()
      if (body?.code === 0) {
        if (scope === 'all') {
          // 全部用户已从服务端清除：一并清掉本机的登录态与全部本地钱包缓存，
          // 避免同名账号重新注册后看到重置前的旧交易/旧余额（后端只返回匿名流水）
          logout()
          try { localStorage.removeItem('TOKEN_WALLET_APP') } catch {}
          try { localStorage.removeItem('LAST_TOKEN_WALLET_USER') } catch {}
        }
        navigate('/', { replace: true })
      } else {
        setErr(apiErr(body?.message, lang) || tr('resetFailed'))
      }
    } catch (e) {
      setErr(tr('networkError'))
    }
  }

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h1>{tr('title')}</h1>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
          <div style={{ marginLeft: 12, display: 'inline-flex', gap: 6 }}>
            <button type="button" className={lang === 'en' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('en')}>English</button>
            <button type="button" className={lang === 'zh' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('zh')}>繁體中文</button>
          </div>
          <ExitButton hideAccount lang={lang} />
        </div>
      </div>
      <div style={{ marginTop: 12, display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <button type="button" className="btn" onClick={() => refresh(true)} disabled={loading} style={{ background: '#1677ff', border: '1px solid #1677ff', color: '#fff', borderRadius: 6, padding: '6px 12px', cursor: 'pointer' }}>
          {loading ? '...' : tr('refresh')}
        </button>
        <button type="button" className="btn btn-danger" onClick={() => onLogout('all')} style={{ borderRadius: 6, padding: '6px 12px', cursor: 'pointer' }}>{tr('allLogout')}</button>
        {err ? <span style={{ color: '#a61d24' }}>{err}</span> : null}
      </div>

      <div style={{ marginTop: 16, border: '1px solid #eee', borderRadius: 12, padding: 16, background: '#fff' }}>
        <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>{tr('statusTable')}</div>
        <div className="table-wrap">
          <table className="simple-table" style={{ width: '100%', textAlign: 'right' }}>
            <thead>
              <tr>
                <th style={{ textAlign: 'right' }}>{tr('count')}</th>
                <th style={{ textAlign: 'center' }}>{tr('type')}</th>
                <th style={{ textAlign: 'center' }}>{tr('status')}</th>
                <th style={{ textAlign: 'center' }}>{tr('time')}</th>
                <th style={{ textAlign: 'right' }}>{tr('duration')}</th>
              </tr>
            </thead>
            <tbody>
              {(events || []).slice(0, 50).map((e, idx) => {
                const d = new Date(e.time)
                const pad = (n) => String(n).padStart(2, '0')
                const timeStr = `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
                return (
                  <tr key={idx}>
                    <td className="right">{e.count}</td>
                    <td style={{ textAlign: 'center' }}><span className="tag">{e.token_type}</span></td>
                    <td style={{ textAlign: 'center' }}>{e.status === 'issue' ? <span className="tag">issue</span> : <span className="tag tag-green">verify</span>}</td>
                    <td style={{ textAlign: 'center' }}>{timeStr}</td>
                    <td className="right">{Number.isFinite(e.duration_ms) ? Number(e.duration_ms).toFixed(0) : '0'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <div style={{ fontSize: 12, color: '#888', marginTop: 8 }}>{tr('durationNote')}</div>
      </div>
    </div>
  )
}
