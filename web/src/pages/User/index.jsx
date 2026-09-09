import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import ExitButton from '../../components/ExitButton'
import apiErr from '../../errmsg'
import { broadcastDataChanged } from '../../datachannel'
import wallet from './wallet.svg'
import './styles.css'
import { useAuth } from '../../store/auth'

export default function User() {
  const { account, user, transactions, password, logout } = useAuth()
  const navigate = useNavigate()
  const [tokenQueryInput, setTokenQueryInput] = useState('')
  const [tokenQuery, setTokenQuery] = useState('')
  const [currentUser, setCurrentUser] = useState('')
  const [userData, setUserData] = useState({ tokens: [], records: [] })
  const [addOpen, setAddOpen] = useState(false)
  const [operateOpen, setOperateOpen] = useState(false)
  const [operateType, setOperateType] = useState('add')
  const [selectedTokenId, setSelectedTokenId] = useState(null)
  const [lang, setLang] = useState('en')
  const [addName, setAddName] = useState('')
  const [addType, setAddType] = useState('')
  const [opAmount, setOpAmount] = useState('')
  const [operateLoading, setOperateLoading] = useState(false)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(5)

  const tr = (k) => {
    const dict = {
      title: { en: 'Token Wallet', zh: 'Token 錢包管理' },
      inputToken: { en: 'Enter token name', zh: '請輸入 Token 名稱' },
      search: { en: 'Search', zh: '搜尋' },
      currentUser: { en: 'Current user', zh: '目前使用者' },
      assets: { en: 'Assets', zh: 'Token 資產' },
      addGroup: { en: 'Add Token Group', zh: '新增 Token 群組' },
      available: { en: 'Available', zh: '可用餘額' },
      add: { en: 'Add', zh: '增加' },
      reduce: { en: 'Reduce', zh: '減少' },
      activity: { en: 'Activity', zh: '操作紀錄' },
      token: { en: 'Token', zh: 'Token' },
      type: { en: 'Type', zh: '類型' },
      op: { en: 'Operation', zh: '操作' },
      amount: { en: 'Amount', zh: '數量' },
      time: { en: 'Time', zh: '時間' },
      duration: { en: 'Duration(ms)', zh: '耗時(ms)' },
      total: { en: 'Total', zh: '總計' },
      durationNote: { en: 'Duration is the processing time the server recorded for that operation (ms), not a benchmark; for real timing comparisons use the Benchmark page.', zh: '耗時為伺服器為該次操作記錄的處理耗時（毫秒），非基準測試；真實時間對比請以「基準測試」頁為準。' },
      prev: { en: 'Prev', zh: '上一頁' },
      next: { en: 'Next', zh: '下一頁' },
      perPage: { en: 'Per page', zh: '每頁' },
      pageOf: { en: 'Page {cur} / {tot} · {n} total', zh: '第 {cur} / {tot} 頁 · 共 {n} 筆' },
      modalAddTitle: { en: 'Add Token Group', zh: '新增 Token 群組' },
      tokenName: { en: 'Token Name', zh: 'Token 名稱' },
      pleaseName: { en: 'Please input name', zh: '請輸入名稱' },
      typeLabel: { en: 'Type', zh: '類型' },
      pleaseType: { en: 'Please select type', zh: '請選擇類型' },
      cancel: { en: 'Cancel', zh: '取消' },
      confirm: { en: 'Confirm', zh: '確定' },
      modalOpAdd: { en: 'Add', zh: '增加' },
      modalOpReduce: { en: 'Reduce', zh: '減少' },
      qty: { en: 'Quantity', zh: '數量' },
      qtyRule: { en: 'Please input an integer between 1-9999', zh: '請輸入 1-9999 以內的正整數' },
    }
    return dict[k]?.[lang] || k
  }

  const STORAGE_KEY = 'TOKEN_WALLET_APP'
  const LAST_USER_KEY = 'LAST_TOKEN_WALLET_USER'

  const [tokenTypeOptions, setTokenTypeOptions] = useState([
    { label: 'BBS', value: 'BBS' },
    { label: 'RsaBlind', value: 'RsaBlind' },
    { label: 'CL', value: 'CL' },
    // { label: 'PS', value: 'PS' },
    // { label: 'SPS', value: 'SPS' },
    // { label: 'BbsPlus', value: 'BbsPlus' },
    // { label: 'Other', value: 'Other' },
  ])
  useEffect(() => {
    (async () => {
      try {
        const res = await fetch('/api/user/types')
        const body = await res.json()
        if (body?.code === 0 && Array.isArray(body?.data)) {
          setTokenTypeOptions(body.data.map(t => ({ label: t, value: t })))
        }
      } catch {}
    })()
  }, [])

  const loadUserData = (u, records) => {
    const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    const data = appData[u] || { tokens: [], records: [] }
    if (Array.isArray(records)) {
      data.records = records
      // 以 tokenType + tokenName 维度聚合余额
      const balanceByPair = records.reduce((acc, r) => {
        const key = `${r.tokenType}::${r.tokenName}`
        const sign = r.type === 'add' ? 1 : -1
        acc[key] = (acc[key] || 0) + sign * r.amount
        return acc
      }, {})
      // 每种类型的第一个出现的名称，用于将自动名称 `${type} Wallet` 替换为交易中的真实名称
      const firstNameByType = {}
      records.forEach(r => {
        if (!firstNameByType[r.tokenType] && r.tokenName && r.tokenName !== '-') {
          firstNameByType[r.tokenType] = r.tokenName
        }
      })
      // 先尝试对已有的 token 进行重命名与余额刷新
      data.tokens = (data.tokens || []).map(t => {
        const autoName = `${t.type} Wallet`
        const renamed = (t.name === autoName && firstNameByType[t.type]) ? firstNameByType[t.type] : t.name
        const key = `${t.type}::${renamed}`
        const balance = balanceByPair[key] ?? (t.balance || 0)
        return { ...t, name: renamed, balance }
      })
      // 自动添加缺失的 (type, name) 组合
      const existingPairs = new Set(data.tokens.map(t => `${t.type}::${t.name}`))
      Object.keys(balanceByPair).forEach(key => {
        if (!existingPairs.has(key)) {
          const [type, name] = key.split('::')
          data.tokens.push({
            id: Date.now().toString(36) + Math.random().toString(36).substr(2, 5),
            name,
            type,
            balance: balanceByPair[key]
          })
        }
      })

      // 如果存在该类型的真实名称，移除占位名 `${type} Wallet`
      data.tokens = data.tokens.filter(t => !(t.name === `${t.type} Wallet` && firstNameByType[t.type]))

      // 去重：按 (type, name) 合并，并使用 balanceByPair 的余额
      const uniq = new Map()
      data.tokens.forEach(t => {
        const key = `${t.type}::${t.name}`
        const balance = balanceByPair[key] ?? (t.balance || 0)
        if (!uniq.has(key)) {
          uniq.set(key, { ...t, balance })
        } else {
          const existing = uniq.get(key)
          uniq.set(key, { ...existing, balance })
        }
      })
      data.tokens = Array.from(uniq.values())
    }
    setUserData(data)
    setCurrentUser(u)
    localStorage.setItem(LAST_USER_KEY, u)
    // 如果有自动添加的 Token，保存回去
    if (Array.isArray(records)) {
        appData[u] = data
        localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
    }
  }

  const saveUserData = (data) => {
    const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    appData[currentUser] = data
    localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
    setUserData(data)
  }

  const onSearch = () => {
    setTokenQuery(tokenQueryInput.trim())
  }

  // 账号在服务端已不存在（可能被本窗口注销、或被另一窗口/服务器页重置删除）：
  // 清理本机缓存并返回首页，避免停留在已失效的登录界面
  const goneRef = useRef(false)
  const handleAccountGone = (notify) => {
    if (goneRef.current) return
    goneRef.current = true
    if (notify) window.alert(lang === 'zh'
      ? '此帳號在伺服器端已不存在（可能已被註銷或重置），已返回首頁。'
      : 'This account no longer exists on the server (possibly deregistered or reset); returning to home.')
    try {
      const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
      const key = currentUser || account
      if (key) delete appData[key]
      localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
    } catch {}
    try { localStorage.removeItem(LAST_USER_KEY) } catch {}
    logout()
    navigate('/', { replace: true })
  }
  const rawMissing = (msg) => (typeof msg === 'string' && msg.includes('用户不存在'))

  // 注销（删除）本登录用户：删账号与本机钱包；服务端账本匿名保留
  const onDeregister = async () => {
    const ok = window.confirm(lang === 'zh'
      ? '確定要註銷（刪除）此帳號？帳號與本機錢包將被刪除；伺服器端流水將匿名保留（僅供測試）。'
      : 'Delete this account? The account and local wallet will be removed; server-side records stay anonymized (test only).')
    if (!ok) return
    if (!currentUser || !password) { window.alert(lang === 'zh' ? '請重新登入以繼續操作' : 'Please log in again to continue'); return }
    try {
      const res = await fetch(`/api/user/${encodeURIComponent(currentUser)}/deregister`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      })
      const body = await res.json()
      if (body?.code === 0) {
        broadcastDataChanged() // 通知已打开的服务器页刷新
        try {
          const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
          delete appData[currentUser]
          localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
        } catch {}
        try { localStorage.removeItem(LAST_USER_KEY) } catch {}
        logout()
        navigate('/', { replace: true })
      } else {
        const raw = body?.message || ''
        if (rawMissing(raw)) { handleAccountGone(false); return }
        window.alert(apiErr(raw, lang) || (lang === 'zh' ? '操作失敗' : 'Operation failed'))
      }
    } catch (e) {
      window.alert(lang === 'zh' ? '網路錯誤或伺服器無法使用' : 'Network error or server unavailable')
    }
  }

  const onAddToken = async (values) => {
    const name = (values?.name ?? addName ?? '').trim()
    const type = (values?.type ?? addType ?? '').trim()
    if (!name || !type) { window.alert(lang === 'zh' ? '請輸入名稱並選擇類型' : 'Please input name and select type'); return }
    if (!currentUser) { window.alert(lang === 'zh' ? '請先登入' : 'Please login first'); return }
    // 同类型组已存在：后端不会覆盖已发行凭证，前端直接拦截重复新增
    if (userData.tokens.some(t => t.type === type)) {
      window.alert(lang === 'zh' ? '已存在相同類型的 Token 組' : 'A token group of this type already exists')
      return
    }
    try {
      const res = await fetch(`/api/user/${encodeURIComponent(currentUser)}/tokens`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token_type: type }),
      })
      const body = await res.json()
      if (body?.code === 0) {
        const newToken = { id: Date.now().toString(36), name, type, balance: 0 }
        const data = { ...userData, tokens: [...userData.tokens, newToken] }
        saveUserData(data)
        setAddOpen(false)
        setAddName('')
        setAddType('')
      } else {
        const raw = body?.message || ''
        if (rawMissing(raw)) { handleAccountGone(false); return }
        window.alert(apiErr(raw, lang) || (lang === 'zh' ? '新增失敗' : 'Create failed'))
      }
    } catch (e) {
      window.alert(lang === 'zh' ? '網路錯誤或伺服器無法使用' : 'Network error or server unavailable')
    }
  }

  const openOperate = (id, type) => {
    setSelectedTokenId(id)
    setOperateType(type)
    setOpAmount('')
    setOperateOpen(true)
  }

  const onOperate = async (values) => {
    const amount = parseInt(values?.amount ?? opAmount, 10)
    if (!Number.isInteger(amount) || amount < 1 || amount > 9999) {
      setOpAmount('')
      return
    }
    const token = userData.tokens.find(t => t.id === selectedTokenId)
    if (!token) { window.alert(lang === 'zh' ? '無效的 Token' : 'Invalid token'); return }
    if (!currentUser || !password) { window.alert(lang === 'zh' ? '請重新登入以繼續操作' : 'Please log in again to continue'); return }
    try {
      setOperateLoading(true)
      const url = `/api/user/${encodeURIComponent(currentUser)}/${operateType === 'add' ? 'mint' : 'spend'}`
      const payload = operateType === 'add'
        ? { password, token_type: token.type, amount, description: token.name }
        : { password, token_type: token.type, amount, service: 'wallet', description: token.name }
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const body = await res.json()
      if (body?.code === 0 && Array.isArray(body?.data)) {
        broadcastDataChanged() // 通知已打开的服务器页刷新（mint/spend 成功）
        const records = body.data.map(t => ({
          id: t.id,
          tokenName: t.description || '-',
          serve: t.service,
          tokenType: t.token_type,
          type: t.amount > 0 ? 'add' : 'consume',
          amount: Math.abs(t.amount),
          time: t.time,
          duration: t.duration_seconds,
        }))
        loadUserData(currentUser, records)
        setOperateOpen(false)
        setOpAmount('')
      } else {
        const raw = body?.message || ''
        if (rawMissing(raw)) { handleAccountGone(false); return }
        window.alert(apiErr(raw, lang) || (lang === 'zh' ? '操作失敗' : 'Operation failed'))
      }
    } catch (e) {
      window.alert(lang === 'zh' ? '網路錯誤或伺服器無法使用' : 'Network error or server unavailable')
    } finally {
      setOperateLoading(false)
    }
  }

  useEffect(() => {
    if (account) {
      // First load from local storage to show cached data immediately
      loadUserData(account)
      // Then fetch latest transactions from server
      fetch(`/api/user/${account}/transactions`)
        .then(res => {
          if (res.status === 404) {
            // User not found on server (likely backend reset)
            // Clear local storage for this user and reload
            const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
            delete appData[account]
            localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
            try { sessionStorage.removeItem('AUTH_STATE') } catch {}
            window.location.reload()
            return
          }
          return res.json()
        })
        .then(body => {
          if (body?.code === 0 && Array.isArray(body?.data)) {
            const records = body.data.map(t => ({
              id: t.id,
              tokenName: t.description || '-',
              serve: t.service,
              tokenType: t.token_type,
              type: t.amount > 0 ? 'add' : 'consume',
              amount: Math.abs(t.amount),
              time: t.time,
              duration: t.duration_seconds,
            }))
            // 服务端确认该账号没有任何凭证组且无任何流水（典型场景：服务端已执行
            // “注销全部用户与服务器”，本账号为同名新注册账号）：清掉本地旧缓存，
            // 避免把重置前的旧交易/旧余额显示给同名新账号
            const noServerData = body.data.length === 0
              && Array.isArray(user?.token_types) && user.token_types.length === 0
            if (noServerData) {
              try {
                const appData = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
                delete appData[account]
                localStorage.setItem(STORAGE_KEY, JSON.stringify(appData))
              } catch {}
              localStorage.removeItem(LAST_USER_KEY)
              setUserData({ tokens: [], records: [] })
              return
            }
            loadUserData(account, records)
          }
        })
        .catch(() => {})
    } else {
      const last = localStorage.getItem(LAST_USER_KEY)
      if (last) {
        loadUserData(last)
      }
    }
  }, [account, user])

  // 账号存活校验：窗口回到前台/获得焦点时确认服务端仍存在该账号；
  // 若已被本窗口注销、或已被另一窗口/服务器页注销或重置，自动清理并返回首页
  useEffect(() => {
    if (!account) return
    goneRef.current = false
    let alive = true
    const check = () => {
      fetch(`/api/user/${encodeURIComponent(account)}`)
        .then(r => r.json())
        .then(body => {
          if (!alive) return
          const gone = body && ((body.code === 0 && body.data === null)
            || (body.code !== 0 && String(body.message || '').includes('用户不存在')))
          if (gone) handleAccountGone(true)
        })
        .catch(() => { /* 网络异常不打扰：后续操作/下次聚焦再校验 */ })
    }
    const onVis = () => { if (document.visibilityState === 'visible') check() }
    window.addEventListener('focus', onVis)
    document.addEventListener('visibilitychange', onVis)
    return () => {
      alive = false
      window.removeEventListener('focus', onVis)
      document.removeEventListener('visibilitychange', onVis)
    }
  }, [account])

  // 记录变化/每页条数变化时，把当前页收敛到有效范围
  useEffect(() => {
    const pages = Math.max(1, Math.ceil((userData.records || []).length / pageSize))
    setPage((p) => Math.min(p, pages))
  }, [userData.records, pageSize])

  const columns = [
    { title: tr('token'), dataIndex: 'tokenName', key: 'tokenName', align: 'right' },
    { title: tr('type'), dataIndex: 'tokenType', key: 'tokenType', align: 'right', render: v => <span className="tag">{v}</span> },
    { title: tr('op'), dataIndex: 'type', key: 'type', align: 'right', render: v => v === 'add' ? <span className="tag tag-green">{tr('add')}</span> : <span className="tag tag-red">{tr('reduce')}</span> },
    { title: tr('amount'), dataIndex: 'amount', key: 'amount', align: 'right' },
    { title: tr('time'), dataIndex: 'time', key: 'time', align: 'right', render: (v) => {
      const d = new Date(v)
      const pad = (n) => String(n).padStart(2, '0')
      return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
    } },
    { title: tr('duration'), dataIndex: 'duration', key: 'duration', align: 'right', render: (v) => (Number.isFinite(v) ? Number(v).toFixed(2) : '0.00') },
  ]

  const totalAdd = userData.records.filter(r => r.type === 'add').reduce((s, r) => s + r.amount, 0)
  const totalConsume = userData.records.filter(r => r.type === 'consume').reduce((s, r) => s + r.amount, 0)

  // 操作记录分页
  const allRecords = userData.records || []
  const totalPages = Math.max(1, Math.ceil(allRecords.length / pageSize))
  const pageRecords = allRecords.slice((page - 1) * pageSize, page * pageSize)
  const pageInfoText = tr('pageOf')
    .replace('{cur}', String(page))
    .replace('{tot}', String(totalPages))
    .replace('{n}', String(allRecords.length))

  return (
    <div className="user-page">
      <header className="user-header">
        <div className="header-left">
          <img src={wallet} alt="wallet" width={32} height={32} />
          <div style={{ fontSize: 18, fontWeight: 600, marginLeft: 8 }}>{tr('title')}</div>
          <div style={{ marginLeft: 12, display: 'inline-flex', gap: 6 }}>
            <button type="button" className={lang === 'en' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('en')}>English</button>
            <button type="button" className={lang === 'zh' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('zh')}>繁體中文</button>
          </div>
        </div>
        <div className="header-right">
          <input className="text-input" value={tokenQueryInput} onChange={e => setTokenQueryInput(e.target.value)} placeholder={tr('inputToken')} />
          <button type="button" className="btn btn-primary" onClick={onSearch}>{tr('search')}</button>
          <button type="button" className="btn btn-danger" onClick={onDeregister} title="deregister" style={{ marginLeft: 12 }}>{lang === 'zh' ? '註銷帳號' : 'Deregister'}</button>
          <ExitButton style={{ marginLeft: 12 }} username={currentUser} lang={lang} />
        </div>
      </header>

      <main className="user-main">
        <section className="section">
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>{tr('assets')}</div>
          <div className="grid">
            <div className="card add-card" role="button" tabIndex={0} onClick={() => setAddOpen(true)} onKeyDown={(e) => { if (e.key === 'Enter') setAddOpen(true) }}>
              <div className="add-card-inner">
                <div style={{ fontWeight: 600 }}>{tr('addGroup')}</div>
              </div>
            </div>
            {userData.tokens.filter(token => !tokenQuery || token.name.toLowerCase().includes(tokenQuery.toLowerCase())).map(token => (
              <div key={token.id} className="card">
                <div className="card-header">
                  <div className="card-title">{token.name}</div>
                  <div className="card-extra"><span className="tag">{token.type}</span></div>
                </div>
                <div className="balance">
                  <div className="amount">{token.balance}</div>
                  <div className="label">{tr('available')}</div>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn btn-primary" onClick={() => openOperate(token.id, 'add')}>{tr('add')}</button>
                  <button type="button" className="btn btn-danger" onClick={() => openOperate(token.id, 'consume')}>{tr('reduce')}</button>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="section">
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>{tr('activity')}</div>
          <div className="table-wrap">
            <table className="simple-table">
              <thead>
                <tr>
                  {columns.map(c => (
                    <th key={c.key || c.dataIndex} className={c.align === 'right' ? 'right' : ''}>{c.title}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {pageRecords.map(r => (
                  <tr key={r.id}>
                    {columns.map(c => {
                      const raw = r[c.dataIndex]
                      const cell = typeof c.render === 'function' ? c.render(raw, r) : raw
                      return <td key={c.key || c.dataIndex} className={c.align === 'right' ? 'right' : ''}>{cell}</td>
                    })}
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <td colSpan={2}>{tr('total')}</td>
                  <td>
                    <span className="tag tag-green">+{totalAdd}</span>{' '}
                    <span className="tag tag-red">-{totalConsume}</span>
                  </td>
                  <td></td>
                  <td></td>
                  <td></td>
                </tr>
              </tfoot>
            </table>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 10, marginTop: 8, fontSize: 13, color: '#555' }}>
              <span>{pageInfoText}</span>
              <select
                value={pageSize}
                onChange={(e) => { setPageSize(parseInt(e.target.value, 10)); setPage(1) }}
                style={{ padding: '3px 6px', border: '1px solid #ccc', borderRadius: 4, background: '#fff', color: '#333' }}
              >
                {[5, 10, 20].map(n => <option key={n} value={n}>{tr('perPage')} {n}</option>)}
              </select>
              <button type="button" className="btn" disabled={page <= 1} onClick={() => setPage(p => Math.max(1, p - 1))} style={{ padding: '4px 12px' }}>{tr('prev')}</button>
              <button type="button" className="btn" disabled={page >= totalPages} onClick={() => setPage(p => Math.min(totalPages, p + 1))} style={{ padding: '4px 12px' }}>{tr('next')}</button>
            </div>
          </div>
          <div style={{ fontSize: 12, color: '#888', marginTop: 8 }}>{tr('durationNote')}</div>
        </section>
      </main>

      {addOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-title">{tr('modalAddTitle')}</div>
            <div className="form-row">
              <label className="form-label">{tr('tokenName')}</label>
              <input className="text-input" value={addName} onChange={(e) => setAddName(e.target.value)} placeholder="e.g. My BTC Wallet" />
            </div>
            <div className="form-row">
              <label className="form-label">{tr('typeLabel')}</label>
              <select className="text-input" value={addType} onChange={(e) => setAddType(e.target.value)}>
                <option value="">{tr('pleaseType')}</option>
                {tokenTypeOptions.map(o => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </select>
            </div>
            <div className="modal-actions">
              <button type="button" className="btn" onClick={() => setAddOpen(false)}>{tr('cancel')}</button>
              <button type="button" className="btn btn-primary" onClick={() => onAddToken({ name: addName, type: addType })}>{tr('confirm')}</button>
            </div>
          </div>
        </div>
      )}

      {operateOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-title">{operateType === 'add' ? tr('modalOpAdd') : tr('modalOpReduce')}</div>
          <div className="form-row">
            <label className="form-label">{tr('qty')}</label>
            <input className="text-input" type="number" min={1} max={9999} step={1} value={opAmount} onChange={(e) => setOpAmount(e.target.value)} placeholder={tr('qtyRule')} />
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            {[10, 50, 100].map(n => (
              <button key={n} type="button" className="btn" onClick={() => setOpAmount(String(n))}>{n}</button>
            ))}
          </div>
          <div className="modal-actions" style={{ marginTop: 16 }}>
            <button type="button" className="btn" onClick={() => setOperateOpen(false)}>{tr('cancel')}</button>
            <button type="button" className="btn btn-primary" disabled={operateLoading} onClick={() => onOperate({ amount: opAmount })}>{operateLoading ? '...' : tr('confirm')}</button>
          </div>
        </div>
      </div>
    )}
  </div>
  )
}
