// A minimal DOM for running the elements under node:test. It keeps each
// element's shadow root as a list of nodes whose innerHTML is a string,
// which is enough to check what an element renders. It parses nothing,
// so querySelector always finds nothing.

/** Every innerHTML any node was given, in order: each one is a frame the person could see. */
export const renders: string[] = []

class Node {
  private html = ''
  get innerHTML(): string { return this.html }
  set innerHTML(v: string) { this.html = v; renders.push(v) }
  textContent = ''
  className = ''
  style: Record<string, string> = {}
  dataset: Record<string, string> = {}
  private attrs = new Map<string, string>()
  getAttribute(n: string): string | null { return this.attrs.get(n) ?? null }
  setAttribute(n: string, v: string): void { this.attrs.set(n, String(v)) }
  removeAttribute(n: string): void { this.attrs.delete(n) }
  hasAttribute(n: string): boolean { return this.attrs.has(n) }
  querySelector(): null { return null }
  querySelectorAll(): never[] { return [] }
  replaceChildren(): void { this.innerHTML = '' }
  focus(): void {}
}

class ShadowRoot {
  adoptedStyleSheets: unknown[] = []
  activeElement = null
  children: Node[] = []
  append(...n: Node[]): void { this.children.push(...n) }
  addEventListener(): void {}
  querySelector(): null { return null }
  /** Everything the root shows, as one string. */
  get text(): string { return this.children.map(c => c.innerHTML + c.textContent).join('') }
}

class HTMLElement extends Node {
  isConnected = true
  shadowRoot: ShadowRoot | null = null
  attachShadow(): ShadowRoot { return (this.shadowRoot = new ShadowRoot()) }
  dispatchEvent(): boolean { return true }
  addEventListener(): void {}
}

const g = globalThis as Record<string, unknown>
g.HTMLElement = HTMLElement
g.CSSStyleSheet = class { replaceSync(): void {} }
g.CSS = { escape: (s: string) => s }
g.customElements = { get: () => undefined, define: () => {} }
g.requestAnimationFrame = (f: () => void) => setTimeout(f, 0)
g.document = { createElement: () => new Node(), visibilityState: 'visible' }
g.location = { href: 'https://app.example/account', origin: 'https://app.example', pathname: '/account', search: '' }

export type { ShadowRoot }
