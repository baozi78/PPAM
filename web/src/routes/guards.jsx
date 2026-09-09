import { Navigate } from 'react-router-dom'
import { useAuth } from '../store/auth'

export function RequireAuth({ children }) {
  const { isAuthenticated } = useAuth()
  if (!isAuthenticated) return <Navigate to="/" replace />
  return children
}

export function RequireRole({ roles, children }) {
  const { isAuthenticated, role } = useAuth()
  if (!isAuthenticated) return <Navigate to="/" replace />
  if (!roles?.includes(role)) return <Navigate to="/" replace />
  return children
}
