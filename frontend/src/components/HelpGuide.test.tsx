/**
 * @vitest-environment jsdom
 *
 * Help guide drawer tests (MosNIC 1.30.4, help-guides brief §8.1).
 * Drawer open/close via link, "?", Escape, scrim and ✕; "?" ignored
 * while typing in a form field; a page with no entry renders no link.
 */
import { describe, expect, it, afterEach } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { HelpGuideLink, HelpGuideProvider } from './HelpGuide'

afterEach(() => cleanup())

function renderPage(guideId = 'snmp', path = '/snmp') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <HelpGuideProvider>
        <div>
          <HelpGuideLink guideId={guideId} />
          <input aria-label="search box" defaultValue="" />
        </div>
      </HelpGuideProvider>
    </MemoryRouter>,
  )
}

describe('HelpGuideLink', () => {
  it('renders the link for a page with a guide', () => {
    renderPage()
    expect(screen.getByRole('button', { name: /Help guide for SNMP/i })).toBeTruthy()
  })

  it('renders no link for a page with no entry', () => {
    renderPage('no-such-guide')
    expect(screen.queryByRole('button', { name: /Help guide/i })).toBeNull()
  })
})

describe('drawer open/close', () => {
  it('opens via the link and closes via ✕, returning focus to the link', async () => {
    renderPage()
    const link = screen.getByRole('button', { name: /Help guide for SNMP/i })
    link.focus() // a real click focuses the button first; jsdom does not
    fireEvent.click(link)
    expect(await screen.findByRole('dialog', { name: /SNMP — Help guide/i })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'What it does' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Close help guide/i }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(document.activeElement).toBe(link)
  })

  it('closes via the scrim', async () => {
    renderPage()
    fireEvent.click(screen.getByRole('button', { name: /Help guide for SNMP/i }))
    expect(await screen.findByRole('dialog')).toBeTruthy()
    fireEvent.click(screen.getByTestId('help-guide-scrim'))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('closes via Escape', async () => {
    renderPage()
    fireEvent.click(screen.getByRole('button', { name: /Help guide for SNMP/i }))
    expect(await screen.findByRole('dialog')).toBeTruthy()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('opens via "?" and shows the current page’s guide', async () => {
    renderPage('snmp', '/snmp')
    fireEvent.keyDown(document, { key: '?' })
    expect(await screen.findByRole('dialog', { name: /SNMP — Help guide/i })).toBeTruthy()
  })

  it('"?" does nothing on a page with no guide', () => {
    renderPage('snmp', '/login')
    fireEvent.keyDown(document, { key: '?' })
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('"?" is ignored while typing in a form field', () => {
    renderPage()
    const input = screen.getByLabelText('search box')
    input.focus()
    fireEvent.keyDown(input, { key: '?' })
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('pill nav scrolls to the section', async () => {
    renderPage()
    fireEvent.click(screen.getByRole('button', { name: /Help guide for SNMP/i }))
    await screen.findByRole('dialog')
    const el = document.getElementById('help-guide-section-4')
    expect(el).toBeTruthy()
    const spy = { called: false }
    el!.scrollIntoView = () => {
      spy.called = true
    }
    fireEvent.click(screen.getByRole('button', { name: 'Common problems' }))
    expect(spy.called).toBe(true)
  })
})
