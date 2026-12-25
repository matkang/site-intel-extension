/**
 * Safe DOM construction helpers.
 * Never assigns HTML strings or evaluates code, so untrusted
 * API strings are always inserted as text nodes (Mozilla AMO requirement).
 */

const ALLOWED_ATTRS = /^(class|id|type|title|role|href|src|alt|target|rel|tabindex|placeholder|autocomplete|spellcheck|disabled|hidden|loading|decoding|referrerpolicy|width|height|for|name|value|aria-[a-z-]+|data-[a-z0-9-]+)$/;

/**
 * Create an element.
 * props: { class, text, attrs: {...}, dataset: {...}, on: { click: fn }, style: { backgroundColor: "..." } }
 * children: array of nodes or strings (strings become text nodes).
 */
export function h(doc, tag, props = {}, children = []) {
  const node = doc.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.setAttribute("class", String(value));
    else if (key === "text") node.textContent = String(value);
    else if (key === "attrs") {
      for (const [a, v] of Object.entries(value || {})) {
        if (v === undefined || v === null || v === false) continue;
        if (!ALLOWED_ATTRS.test(a)) continue;
        if ((a === "href" || a === "src") && !isSafeUrlAttr(a, String(v))) continue;
        node.setAttribute(a, v === true ? "" : String(v));
      }
    } else if (key === "dataset") {
      for (const [dk, dv] of Object.entries(value || {})) node.setAttribute("data-" + dk, String(dv));
    } else if (key === "on") {
      for (const [evt, fn] of Object.entries(value || {})) if (typeof fn === "function") node.addEventListener(evt, fn);
    } else if (key === "style") {
      for (const [sk, sv] of Object.entries(value || {})) node.style[sk] = String(sv);
    } else if (ALLOWED_ATTRS.test(key)) {
      node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  append(node, children);
  return node;
}

function isSafeUrlAttr(attr, value) {
  const v = value.trim();
  if (attr === "href") return /^https?:\/\//i.test(v) || v.startsWith("#");
  // src: self-hosted, https/http images, or safe image data URLs.
  return /^(https?:\/\/|icons\/|[a-z0-9_-]+\.(png|svg)$)/i.test(v) || /^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml|x-icon|vnd\.microsoft\.icon)[;,]/i.test(v);
}

export function append(parent, children) {
  const doc = parent.ownerDocument;
  const list = Array.isArray(children) ? children : [children];
  for (const c of list) {
    if (c === undefined || c === null || c === false) continue;
    if (Array.isArray(c)) append(parent, c);
    else if (typeof c === "string" || typeof c === "number") parent.appendChild(doc.createTextNode(String(c)));
    else parent.appendChild(c);
  }
  return parent;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

export function replace(node, children) {
  clear(node);
  return append(node, children);
}

/** Small status dot + label used for check rows. */
export function stateClass(state) {
  return ["good", "ok", "warn", "bad", "muted"].includes(state) ? state : "muted";
}
