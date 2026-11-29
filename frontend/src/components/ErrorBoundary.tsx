import { Component, type ReactNode } from 'react'

interface Props {
  children: ReactNode
}

interface State {
  error: Error | null
}

/**
 * Catches render errors in a single page so one broken page can never
 * blank the whole app again. Shows a fallback with a way back instead.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error) {
    // eslint-disable-next-line no-console
    console.error('Page crashed (caught by ErrorBoundary):', error)
  }

  render() {
    if (this.state.error) {
      return (
        <div className="rounded-lg border border-red-300 bg-red-50 p-6 dark:border-red-800 dark:bg-red-950" role="alert">
          <h2 className="text-base font-semibold text-red-800 dark:text-red-200">Something went wrong on this page</h2>
          <p className="mt-1 text-sm text-red-700 dark:text-red-300">
            The rest of the app is still working. Try reloading the page, or go back to the dashboard.
          </p>
          <p className="mt-2 font-mono text-xs break-all text-red-600 dark:text-red-400">{this.state.error.message}</p>
          <div className="mt-4 flex gap-2">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-lg bg-teal-600 px-3 py-2 text-sm font-medium text-white hover:bg-teal-700"
            >
              Reload page
            </button>
            <button
              type="button"
              onClick={() => {
                this.setState({ error: null })
                window.location.href = '/'
              }}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800"
            >
              Go to dashboard
            </button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}
