import React, { createContext, useContext, useState, useEffect } from 'react'

const AuthContext = createContext(null)

// 登录态按“标签页/窗口”隔离：存 sessionStorage（每个窗口一份，
// 刷新保留、关窗清除），两个窗口可分别登录不同用户互不覆盖。
const AUTH_KEY = 'AUTH_STATE'
// 历史版本把登录态存在 localStorage（所有窗口共享，后登者覆盖）：
// 挂载时清理一次，避免残留干扰。
const LEGACY_AUTH_KEY = 'AUTH_STATE'

function readAuth() {
  try {
    const saved = window.sessionStorage.getItem(AUTH_KEY)
    if (saved) {
      const data = JSON.parse(saved)
      // 历史版本可能存过明文密码：读取后立即清除并重写，不回填到内存
      if (data.password !== undefined) {
        const { password: _drop, ...rest } = data
        window.sessionStorage.setItem(AUTH_KEY, JSON.stringify(rest))
      }
      return data
    }
  } catch (e) { /* 忽略：隐私模式等场景下不可用 */ }
  return null
}

export function AuthProvider({ children }) {
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [role, setRole] = useState(null)
  const [account, setAccount] = useState(null)
  const [user, setUser] = useState(null)
  const [transactions, setTransactions] = useState([])
  // 密码仅在内存中保存（会话内使用）；不写入任何存储
  const [password, setPassword] = useState(null)

  useEffect(() => {
    // 清除历史 localStorage 登录态（窗口共享 + 可能含明文密码的旧版本残留）
    try { window.localStorage.removeItem(LEGACY_AUTH_KEY) } catch {}
    const data = readAuth()
    if (data) {
      setIsAuthenticated(!!data.isAuthenticated)
      setRole(data.role || null)
      setAccount(data.account || null)
      setUser(data.user || null)
      setTransactions(Array.isArray(data.transactions) ? data.transactions : [])
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const persist = (state) => {
    const { password: _drop, ...rest } = state
    window.sessionStorage.setItem(AUTH_KEY, JSON.stringify(rest))
  }

  const login = (r, data) => {
    setIsAuthenticated(true)
    setRole(r)
    if (data) {
      setAccount(data.account || null)
      setUser(data.user || null)
      setTransactions(data.transactions || [])
      setPassword(data.password || null) // 仅内存
      persist({
        isAuthenticated: true,
        role: r,
        account: data.account || null,
        user: data.user || null,
        transactions: data.transactions || [],
        password: data.password || null,
      })
    }
  }
  const logout = () => {
    setIsAuthenticated(false)
    setRole(null)
    setAccount(null)
    setUser(null)
    setTransactions([])
    setPassword(null)
    try { window.sessionStorage.removeItem(AUTH_KEY) } catch {}
  }
  return (
    <AuthContext.Provider value={{ isAuthenticated, role, account, user, transactions, password, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
