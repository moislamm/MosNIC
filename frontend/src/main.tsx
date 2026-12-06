import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { AuthProvider } from './context/AuthContext'
import { ToastProvider } from './components/ui'
import { applyIconSet, applyTheme, storedIconSet, storedTheme } from './theme'
import './index.css'

// 1.27.0: paint the user's saved theme + icon set before the first
// render, from localStorage (the /my-settings copy is the source of
// truth and re-applies on load). A bad stored value falls back to
// mosnic-current / standard — never a broken page.
applyTheme(storedTheme())
applyIconSet(storedIconSet())

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <App />
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  </React.StrictMode>,
)
