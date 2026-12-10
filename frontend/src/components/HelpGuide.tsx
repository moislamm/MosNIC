/**
 * Shared Help guide drawer + link (MosNIC 1.30.4, help-guides brief §6).
 *
 * One component for every page: `HelpGuideLink` in the PageHeader
 * actions slot opens the drawer for that page's guide; `?` opens the
 * current page's guide; the drawer closes via ✕, scrim, Escape, or the
 * footer Help index link. Focus moves to the close button on open and
 * back to the trigger on close; the drawer is role=dialog aria-modal.
 *
 * A page with no registry entry renders no link at all (HelpGuideLink
 * returns null) — never a dead link, never an empty drawer.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { GUIDE_SECTION_HEADINGS, GUIDE_TITLES, guideIdForPath } from '../help/guideMeta'
import type { GuideEntry } from '../help/guides'

/* 1.35.3: the full guide prose (~135 kB + engine configs) is a
 * lazy chunk, fetched only when a drawer opens (preloaded on
 * link hover/focus). The shell carries guideMeta only. A failed
 * load clears the cached promise so the next click retries. */
let guidesPromise: Promise<typeof import('../help/guides')> | null = null
function loadGuides(): Promise<typeof import('../help/guides')> {
  if (!guidesPromise) {
    guidesPromise = import('../help/guides').catch((e) => {
      guidesPromise = null
      throw e
    })
  }
  return guidesPromise
}
function preloadGuides() {
  void loadGuides().catch(() => undefined)
}

const HelpGuideContext = createContext<{ openGuide: (id: string) => void } | null>(null)

export function HelpGuideLink({ guideId }: { guideId: string }) {
  const ctx = useContext(HelpGuideContext)
  const title = GUIDE_TITLES[guideId]
  if (!title || !ctx) return null
  return (
    <button
      type="button"
      onClick={() => ctx.openGuide(guideId)}
      onPointerEnter={preloadGuides}
      onFocus={preloadGuides}
      aria-label={`Help guide for ${title}`}
      className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
    >
      <span
        aria-hidden="true"
        className="flex h-4 w-4 items-center justify-center rounded-full border border-current text-[10px] font-bold leading-none"
      >
        ?
      </span>
      Help guide
      <kbd className="rounded border border-slate-300 px-1 text-[10px] font-normal dark:border-slate-600">?</kbd>
    </button>
  )
}

function HelpGuideDrawer({ guide, onClose }: { guide: GuideEntry; onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null)
  const bodyRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    closeRef.current?.focus()
  }, [])

  function scrollToSection(i: number) {
    bodyRef.current
      ?.querySelector(`#help-guide-section-${i}`)
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <>
      <div
        data-testid="help-guide-scrim"
        className="fixed inset-0 z-40 bg-black/50"
        aria-hidden="true"
        onClick={onClose}
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={`${guide.title} — Help guide`}
        className="help-guide-drawer fixed right-0 top-0 z-50 flex h-full w-[min(480px,100vw)] flex-col bg-white shadow-2xl dark:bg-slate-900"
      >
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-teal-700 dark:text-teal-300">
                Help guide
              </p>
              <h2 className="mt-1 text-lg font-bold leading-tight">{guide.title} — Help guide</h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{guide.subtitle}</p>
            </div>
            <button
              ref={closeRef}
              type="button"
              onClick={onClose}
              aria-label="Close help guide"
              className="shrink-0 rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              ✕
            </button>
          </div>
          <nav className="mt-3 flex flex-wrap gap-2" aria-label="Guide sections">
            {GUIDE_SECTION_HEADINGS.map((heading, i) => (
              <button
                key={heading}
                type="button"
                onClick={() => scrollToSection(i)}
                className="rounded-full border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-600 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {heading}
              </button>
            ))}
          </nav>
        </div>
        <div ref={bodyRef} className="flex-1 overflow-y-auto px-5 py-4">
          {guide.sections.map((section, i) => (
            <section key={section.heading} id={`help-guide-section-${i}`} className="mb-6 scroll-mt-4">
              <h3 className="text-base font-semibold">{section.heading}</h3>
              {section.paragraphs.map((p, j) => (
                <p key={j} className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  {p}
                </p>
              ))}
            </section>
          ))}
        </div>
        <div className="border-t border-slate-200 px-5 py-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <p>{guide.versionLine}</p>
          <p className="mt-1">
            Stuck? The{' '}
            <Link to="/help" onClick={onClose} className="font-medium text-teal-700 underline dark:text-teal-300">
              Help index
            </Link>{' '}
            lists every guide.
          </p>
        </div>
      </aside>
    </>
  )
}

export function HelpGuideProvider({ children }: { children: ReactNode }) {
  const [openId, setOpenId] = useState<string | null>(null)
  const [guide, setGuide] = useState<GuideEntry | undefined>(undefined)
  const triggerRef = useRef<HTMLElement | null>(null)
  const location = useLocation()
  const navigate = useNavigate()

  const openGuide = useCallback((id: string) => {
    if (!GUIDE_TITLES[id]) return
    triggerRef.current = document.activeElement as HTMLElement | null
    setOpenId(id)
  }, [])

  // Fetch the lazy guide chunk for the open drawer.
  useEffect(() => {
    if (!openId) return
    let alive = true
    loadGuides()
      .then((m) => {
        if (alive) setGuide(m.getGuide(openId))
      })
      .catch(() => {
        if (alive) setOpenId(null)
      })
    return () => {
      alive = false
    }
  }, [openId])

  const closeGuide = useCallback(() => {
    setOpenId(null)
    setGuide(undefined)
    triggerRef.current?.focus?.()
    triggerRef.current = null
  }, [])

  // Escape closes the open drawer.
  useEffect(() => {
    if (!openId) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeGuide()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [openId, closeGuide])

  // "?" opens the current page's guide when the drawer is closed and
  // focus is not in an input, textarea or select. No other global "?"
  // shortcut exists in the app (GlobalSearch uses Ctrl+K; WidgetCard
  // and Dashboard only use Escape), so this key is free.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '?' || e.ctrlKey || e.metaKey || e.altKey) return
      const target = e.target as HTMLElement | null
      const tag = target?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return
      if (openId) return
      const id = guideIdForPath(location.pathname)
      if (!id) return
      e.preventDefault()
      openGuide(id)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [openId, location.pathname, openGuide])

  // The Help index navigates with state { openGuide } — open that
  // guide once the navigation lands, then clear the state so going
  // back does not reopen it.
  useEffect(() => {
    const state = location.state as { openGuide?: string } | null
    if (state?.openGuide && GUIDE_TITLES[state.openGuide]) {
      openGuide(state.openGuide)
      navigate(location.pathname, { replace: true, state: {} })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname, location.state])


  return (
    <HelpGuideContext.Provider value={{ openGuide }}>
      {children}
      {guide && <HelpGuideDrawer guide={guide} onClose={closeGuide} />}
    </HelpGuideContext.Provider>
  )
}
