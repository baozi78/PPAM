import { createBrowserRouter } from 'react-router-dom'
import App from '../App'
import Login from '../pages/Login'
import User from '../pages/User'
import Server from '../pages/Server'
import Benchmark from '../pages/Benchmark'

export const router = createBrowserRouter([
  { path: '/', element: <Login /> },
  {
    element: <App />,
    children: [
      { path: '/user', element: <User /> },
      { path: '/server', element: <Server /> },
      { path: '/test', element: <Benchmark /> },
    ],
  },
])
