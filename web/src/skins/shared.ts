import type { Actions } from "../actions"
import { el, keycaps, modSymbol } from "../dom"
import { fmtCount, fmtRowTime, fmtUnread, isAccountGoogle } from "../format"
import { icon } from "../icons"
import type { AccountTrouble, AppState, ViewClock } from "../types"
import { populateFolderNav } from "../views/folders"

export function troubleLabel(t: AccountTrouble, offline = false): string {
  if (t.reason === "keychainWouldAsk" || t.kind === "Keychain") return "Keychain locked"
  if (t.kind === "SignIn") return "Sign in again"
  if (t.kind === "Certificate") return "Certificate error"
  if (t.kind === "ServerRefusing") return "Server refused"
  if (t.kind === "Storage") return "Couldn’t save"
  if (t.kind === "Offline") {
    return !offline && t.reason === "serverUnreachable" ? "Can’t reach server" : "Offline"
  }
  switch (t.reason) {
    case "timeout":
      return "Timed out"
    case "rateLimited":
      return "Rate limited"
    case "serverUnavailable":
      return "Server unavailable"
    case "serverRefused":
      return "Server refused"
    case "permissionDenied":
      return "Access denied"
    case "invalidEndpoint":
      return "Invalid server"
    case "mailboxMissing":
      return "Mailbox missing"
    case "invalidResponse":
    case "invalidJsonShape":
    case "protocolError":
      return "Unexpected reply"
    case "transportFailed":
      return "Connection failed"
    case "invalidCheckpoint":
      return "Sync reset needed"
    case "limitExceeded":
      return "Sync limit reached"
    case "unsupported":
      return "Unsupported"
    default:
      return "Couldn’t check mail"
  }
}

export function troubleSeverity(t: AccountTrouble): "error" | "warn" | "muted" {
  if (t.reason === "keychainWouldAsk" || t.kind === "Keychain") return "warn"
  if (
    t.kind === "SignIn" ||
    t.kind === "Certificate" ||
    t.kind === "Storage" ||
    t.reason === "permissionDenied" ||
    t.reason === "invalidEndpoint"
  ) {
    return "error"
  }
  return "muted"
}

export function troubleDetail(
  t: AccountTrouble,
  server: string | null | undefined,
  kind: string,
  offline: boolean,
  clock: ViewClock | null = null,
): string {
  const srv = isAccountGoogle(kind) ? "Gmail" : server || "the server"
  const when = t.since_ms > 0 ? fmtRowTime(t.since_ms, clock) : ""
  const since = when ? ` since ${when}` : ""
  const tries = t.attempts > 1 ? ` · ${fmtCount(t.attempts)} tries` : ""
  if (t.reason === "keychainWouldAsk" || t.kind === "Keychain") {
    return "Keychain is locked. Unlock Keychain in the desktop app to check this account."
  }
  if (t.kind === "SignIn") return "Needs to be signed in again in the desktop app."
  if (t.kind === "Certificate") return `The certificate for ${srv} isn’t trusted.`
  if (t.kind === "Storage") return "Mail couldn’t be saved on this device."
  if (t.kind === "Offline") {
    return offline ? `Offline${since}.` : `Can’t reach ${srv}${since}${tries}.`
  }
  if (t.kind === "ServerRefusing") {
    return t.reason === "signInNeeded"
      ? `${srv} refused sign-in${since}${tries}.`
      : `${srv} refused the connection${since}${tries}.`
  }
  switch (t.reason) {
    case "timeout":
      return `${srv} timed out${since}${tries}.`
    case "rateLimited":
      return `${srv} asked Crypt to slow down${since}${tries}.`
    case "serverUnavailable":
      return `${srv} has been unavailable${since}${tries}.`
    case "serverRefused":
      return `${srv} refused the connection${since}${tries}.`
    case "permissionDenied":
      return `${srv} denied access. Sign in again in the desktop app.`
    case "invalidEndpoint":
      return "The saved server address isn’t valid. Remove and add this account again in the desktop app."
    case "mailboxMissing":
      return `The mailbox wasn’t found on ${srv}${since}.`
    case "invalidResponse":
    case "invalidJsonShape":
    case "protocolError":
      return `Unexpected reply from ${srv}${since}${tries}.`
    case "transportFailed":
      return `Connection to ${srv} failed${since}${tries}.`
    case "invalidCheckpoint":
      return `Sync state with ${srv} needs to reset. Try again.`
    case "limitExceeded":
      return `A message or folder exceeded Crypt’s sync limit on ${srv}.`
    case "unsupported":
      return `${srv} doesn’t support an operation Crypt needed.`
    default:
      return isAccountGoogle(kind) || server
        ? `Not syncing with ${srv}${since}${tries}.`
        : `Not syncing${since}${tries}.`
  }
}

export function canCompose(state: AppState): boolean {
  const accounts = state.dir?.accounts
  if (!accounts || accounts.length === 0) return false
  return accounts.some((a) => a.rights.can_draft)
}

export function activePlaceTitle(state: AppState): string {
  if (state.searchQuery !== null) return "Search"
  const dir = state.dir
  if (state.scope === "@inboxes") {
    return (dir?.accounts.length ?? 0) > 1 ? "All inboxes" : "Inbox"
  }
  const unified = dir?.unified.find((b) => b.id === state.scope)
  if (unified) return unified.name
  const box = dir?.boxes.find((b) => b.id === state.scope)
  if (box) {
    if (box.role === "inbox") {
      const acct = dir?.accounts.find((a) => a.info.id === box.account)
      return acct?.info.name || acct?.info.address || box.name
    }
    return box.leaf || box.name
  }
  return state.view?.title || "Mail"
}

export function unreadSummary(state: AppState, compact = false): string {
  if (state.searchQuery !== null) {
    if (state.loadingList) return "Searching…"
    return `${fmtCount(state.searchTotal)} ${state.searchTotal === 1 ? "result" : "results"}`
  }
  const tabs = state.view?.tabs ?? []
  const activeTabId = state.tab ?? state.view?.active_tab
  const activeTab = state.scope === "@inboxes" ? tabs.find((t) => t.id === activeTabId) : undefined
  const unread = activeTab ? activeTab.unread : (state.view?.count.unread ?? state.dir?.inbox.unread ?? 0)
  const base = fmtUnread(unread, compact)
  const offline = state.offline || state.dir?.network === "Offline"
  const trouble = state.dir?.accounts.find((a) => a.trouble)?.trouble
  const issue = offline
    ? "Offline"
    : state.checking
      ? "Checking…"
      : trouble
        ? troubleLabel(trouble, offline)
        : ""
  return issue ? `${base} · ${issue}` : base
}

export function renderSearchTrigger(
  label: string,
  actions: Actions,
  className = "",
): HTMLElement {
  return el(
    "button",
    {
      class: `skin-search-btn ${className}`.trim(),
      type: "button",
      "aria-label": label,
      onClick: () => actions.openPalette({ kind: "commands" }),
    },
    icon("search", 15),
    el("span", { class: "skin-search-label" }, label),
    keycaps([modSymbol(), "K"]),
  )
}

export function renderSettingsButton(state: AppState, actions: Actions): HTMLElement {
  return el(
    "button",
    {
      class: `icon-btn${state.settingsOpen ? " is-active" : ""}`,
      type: "button",
      title: "Settings",
      "aria-label": "Settings",
      onClick: () => actions.openSettings(),
    },
    icon("settings", 17),
  )
}

export function renderFoldersToggle(
  state: AppState,
  actions: Actions,
  className = "",
): HTMLElement {
  return el(
    "button",
    {
      class: `icon-btn ${className}`.trim(),
      type: "button",
      title: "Mailboxes",
      "aria-label": "Mailboxes",
      "aria-haspopup": "menu",
      "aria-expanded": state.foldersOpen ? "true" : "false",
      onClick: () => actions.toggleFolders(),
    },
    icon("menu", 17),
  )
}

export function renderSidebar(
  state: AppState,
  actions: Actions,
  opts: { className?: string; header?: HTMLElement | null } = {},
): HTMLElement {
  const nav = el("nav", { class: "skin-sidebar-scroll", "aria-label": "Mailboxes" })
  populateFolderNav(nav, state, actions)
  return el(
    "aside",
    { class: `skin-sidebar ${opts.className ?? ""}`.trim() },
    opts.header ?? null,
    nav,
  )
}