/**
 * Help index (/help, MosNIC 1.30.4, help-guides brief §6).
 *
 * Renders the same guide registry as cards, grouped like the nav
 * (Overview / Engines / Output / System). Clicking a card navigates
 * to that page and opens its guide (via location state, which the
 * HelpGuideProvider picks up on landing). No per-guide routes in v1.
 */
import { useNavigate } from 'react-router-dom'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { GUIDE_GROUPS, guidesByGroup } from '../help/guides'
import { Card } from '../components/ui'

export default function HelpIndex() {
  const navigate = useNavigate()

  return (
    <div>
      <PageHeader
        title="Help index"
        sub="Every guide, in one place — pick a page to open its guide"
        actions={<HelpGuideLink guideId="help-index" />}
      />
      {GUIDE_GROUPS.map((group) => {
        const guides = guidesByGroup(group)
        if (guides.length === 0) return null
        return (
          <section key={group} className="mb-8">
            <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {group}
            </h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 [&>*]:min-w-0">
              {guides.map((guide) => (
                <Card key={guide.id} className="p-0">
                  <button
                    type="button"
                    onClick={() => navigate(guide.route, { state: { openGuide: guide.id } })}
                    className="flex w-full items-start justify-between gap-3 rounded-lg p-4 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    aria-label={`Read the ${guide.title} guide`}
                  >
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-semibold">{guide.title}</span>
                      <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                        {group} · 5-section guide
                      </span>
                      <span className="mt-1 block truncate text-xs text-slate-500 dark:text-slate-400">
                        {guide.subtitle}
                      </span>
                    </span>
                    <span className="shrink-0 text-sm font-medium text-teal-700 dark:text-teal-300">
                      Read guide →
                    </span>
                  </button>
                </Card>
              ))}
            </div>
          </section>
        )
      })}
    </div>
  )
}
