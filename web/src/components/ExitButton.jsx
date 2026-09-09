import React from 'react'
import { useAuth } from '../store/auth'
import { useNavigate } from 'react-router-dom'

const TEXTS = {
  en: { label: 'Exit', confirm: 'You are about to logout. Continue?' },
  zh: { label: '登出', confirm: '即將登出，是否繼續？' },
}

export default function ExitButton({ style, hideAccount, lang = 'en' }) {
  const { logout, account } = useAuth()
  const navigate = useNavigate()
  const t = TEXTS[lang] || TEXTS.en
  const onClick = () => {
    const ok = window.confirm(t.confirm)
    if (!ok) return
    logout()
    navigate('/', { replace: true })
  }
  return (
    <button
      type="button"
      onClick={onClick}
      style={{
        background: '#a61d24',
        border: '1px solid #a61d24',
        color: '#fff',
        padding: '6px 12px',
        borderRadius: 6,
        cursor: 'pointer',
        ...style
      }}
    >
      {hideAccount ? t.label : `${t.label}${account ? ` (${account})` : ''}`}
    </button>
  )
}
