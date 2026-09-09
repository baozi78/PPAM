import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../../store/auth'
import apiErr from '../../errmsg'
import '../User/styles.css'

const ZH = {
  pageTitle: '選擇入口',
  clientTitle: '客戶端登入',
  clientSub: '登入以管理錢包中的 Token 與交易記錄',
  serverTitle: '服務端頁面',
  serverSub: '檢視伺服器端的 Token 發行與驗證事件',
  benchTitle: '基準測試',
  benchSub: '對比 BBS / RSA / CL / Schnorr 的耗時與理論空間',
  autoRegNote: '未註冊的帳號將於登入時自動註冊。',
  forgotPwd: '忘記密碼？',
  recoverAlert: '暫不支援找回密碼。測試環境中，可在「伺服器」頁執行「註銷全部用戶與伺服器」，之後即可用同一用戶名重新註冊。',
  loginTitle: '使用者登入',
  account: '帳戶',
  password: '密碼',
  accountPh: '請輸入帳戶',
  pwdPh: '請輸入密碼',
  cancel: '取消',
  login: '登入',
  invalidInput: '請輸入帳戶與密碼（僅支援數字與英文字母）',
  loginFail: '登入失敗',
  networkErr: '網路錯誤或伺服器無法使用',
}

const EN = {
  pageTitle: 'Choose an Entry',
  clientTitle: 'User Login',
  clientSub: 'Sign in to manage tokens and transactions in your wallet',
  serverTitle: 'Server Page',
  serverSub: 'View token issuance and verification events on the server',
  benchTitle: 'Benchmark',
  benchSub: 'Compare BBS / RSA / CL / Schnorr time and theoretical space',
  autoRegNote: 'An unregistered account will be auto-registered at login.',
  forgotPwd: 'Forgot password?',
  recoverAlert: 'Password recovery is not supported. In this test environment you can use “Logout All Users & Server” on the Server page, then register the same username again.',
  loginTitle: 'User Login',
  account: 'Account',
  password: 'Password',
  accountPh: 'Enter account',
  pwdPh: 'Enter password',
  cancel: 'Cancel',
  login: 'Login',
  invalidInput: 'Enter account and password (letters and digits only)',
  loginFail: 'Login failed',
  networkErr: 'Network error or server unavailable',
}

export default function Login() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [lang, setLang] = useState('en') // en default
  const T = lang === 'zh' ? ZH : EN
  const [loginOpen, setLoginOpen] = useState(false)
  const [loginAccount, setLoginAccount] = useState('')
  const [loginPassword, setLoginPassword] = useState('')

  const openLogin = () => {
    setLoginAccount('')
    setLoginPassword('')
    setLoginOpen(true)
  }

  const onLogin = async () => {
    const account = (loginAccount || '').trim()
    const password = (loginPassword || '').trim()
    const re = /^[A-Za-z0-9]+$/
    if (!account || !password || !re.test(account) || !re.test(password)) {
      window.alert(T.invalidInput)
      return
    }
    try {
      const res = await fetch('/api/user/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: account, password }),
      })
      const body = await res.json()
      if (body?.code === 0 && body?.data) {
        const { user, transactions } = body.data
        login('user', { account: user.username, user, transactions, password })
        setLoginOpen(false)
        navigate('/user', { replace: true })
      } else {
        window.alert(apiErr(body?.message, lang) || T.loginFail)
      }
    } catch (e) {
      window.alert(T.networkErr)
    }
  }

  const entryStyle = {
    width: 240, minHeight: 84, borderRadius: 10, cursor: 'pointer', border: '1px solid #ddd',
    display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 4, padding: '8px 12px',
  }
  const entryTitle = { fontSize: 17, fontWeight: 600, lineHeight: 1.3 }
  const entrySub = { fontSize: 12, color: '#666', lineHeight: 1.35, textAlign: 'center' }
  const input = { padding: '8px 10px', border: '1px solid #ddd', borderRadius: 8 }

  return (
    <div style={{ padding: 40, display: 'flex', justifyContent: 'center' }}>
      <div style={{ maxWidth: 860, width: '100%', borderRadius: 12, border: '1px solid #eee', background: '#fff', padding: 28 }}>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6, marginBottom: 8 }}>
          <button type="button" className={lang === 'en' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('en')}>English</button>
          <button type="button" className={lang === 'zh' ? 'btn btn-primary' : 'btn'} onClick={() => setLang('zh')}>繁體中文</button>
        </div>
        <h2 style={{ textAlign: 'center', marginBottom: 24 }}>{T.pageTitle}</h2>
        <div style={{ display: 'flex', justifyContent: 'center' }}>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', justifyContent: 'center' }}>
            <button type="button" style={{ ...entryStyle, background: '#1677ff', borderColor: '#1677ff' }} onClick={openLogin}>
              <span style={{ ...entryTitle, color: '#fff' }}>{T.clientTitle}</span>
              <span style={{ ...entrySub, color: 'rgba(255,255,255,0.85)' }}>{T.clientSub}</span>
            </button>
            <button type="button" style={{ ...entryStyle, background: '#a61d24', borderColor: '#a61d24' }} onClick={() => navigate('/server', { replace: true })}>
              <span style={{ ...entryTitle, color: '#fff' }}>{T.serverTitle}</span>
              <span style={{ ...entrySub, color: 'rgba(255,255,255,0.85)' }}>{T.serverSub}</span>
            </button>
            <button type="button" style={entryStyle} onClick={() => navigate('/test', { replace: true })}>
              <span style={entryTitle}>{T.benchTitle}</span>
              <span style={entrySub}>{T.benchSub}</span>
            </button>
          </div>
        </div>
        <div style={{ textAlign: 'center', marginTop: 18, fontSize: 12, color: '#888' }}>{T.autoRegNote}</div>
      </div>

      {loginOpen && (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 16, zIndex: 1000 }}>
          <div style={{ width: '100%', maxWidth: 420, background: '#fff', borderRadius: 12, border: '1px solid #eee', padding: 16 }}>
            <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>{T.loginTitle}</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <span>{T.account}</span>
                <input value={loginAccount} onChange={(e) => setLoginAccount(e.target.value)} placeholder={T.accountPh} style={input} />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <span>{T.password}</span>
                <input type="password" value={loginPassword} onChange={(e) => setLoginPassword(e.target.value)} placeholder={T.pwdPh} style={input} onKeyDown={(e) => e.key === 'Enter' && onLogin()} />
              </label>
              <div
                style={{ fontSize: 12, color: '#888', cursor: 'pointer', textAlign: 'right', textDecoration: 'underline dotted' }}
                title={T.recoverAlert}
                onClick={() => window.alert(T.recoverAlert)}
              >
                {T.forgotPwd}
              </div>
              <div style={{ fontSize: 12, color: '#888' }}>{T.autoRegNote}</div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 8 }}>
                <button type="button" style={{ background: '#fff', border: '1px solid #ddd', borderRadius: 8, padding: '8px 12px', cursor: 'pointer' }} onClick={() => setLoginOpen(false)}>{T.cancel}</button>
                <button type="button" style={{ background: '#1677ff', border: '1px solid #1677ff', color: '#fff', borderRadius: 8, padding: '8px 12px', cursor: 'pointer' }} onClick={onLogin}>{T.login}</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
