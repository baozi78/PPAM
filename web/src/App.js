import { Outlet } from 'react-router-dom'

function App() {
  return (
    <div style={{ padding: 24 }}>
      <div style={{ marginTop: 16 }}>
        <Outlet />
      </div>
    </div>
  )
}

export default App
