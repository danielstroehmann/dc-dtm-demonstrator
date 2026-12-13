// Small client helpers (no inline script – CSP script-src 'self').

// Copy buttons for the API call snippets.
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source || !navigator.clipboard) return;
  navigator.clipboard.writeText(source.textContent).then(() => {
    const label = button.textContent;
    button.textContent = "Copied ✓";
    setTimeout(() => { button.textContent = label; }, 1500);
  });
});

// Confirmations in the app's own dialog instead of the browser's window.confirm().
document.addEventListener("htmx:confirm", (event) => {
  const question = event.detail.question;
  if (!question) return;
  event.preventDefault();
  const dialog = document.getElementById("confirm-dialog");
  dialog.querySelector("[data-confirm-text]").textContent = question;
  dialog.querySelector("[data-confirm-ok]").textContent = event.detail.elt.dataset.confirmLabel || "Confirm";
  dialog.returnValue = "";
  dialog.addEventListener("close", () => {
    if (dialog.returnValue === "ok") event.detail.issueRequest(true);
  }, { once: true });
  dialog.showModal();
});

// Tooltips in the app's style instead of the browser's title bubbles: shown for elements with
// data-tip, and for clipped text (ellipsis) in metric labels and compact tables.
const TRUNCATING = ".metrics small, table.compact td, table.compact th, table.data-table td, table.data-table th";
const tip = document.createElement("div");
tip.className = "tooltip";
tip.setAttribute("role", "tooltip");
document.body.append(tip);

function tipText(el) {
  if (el.dataset.tip) return el.dataset.tip;
  return el.matches(TRUNCATING) && el.scrollWidth > el.clientWidth ? el.textContent.trim() : "";
}

// A hover card (data-tip-card): its <template> child is shown instead of a text – e.g. a rollback's progress
function elapsed(since) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - since));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

let tipOwner = null;

function showTip(el) {
  const card = el.matches("[data-tip-card]") && el.querySelector(":scope > template");
  const text = card ? "" : tipText(el);
  if (!card && !text) return;
  if (card) {
    tip.replaceChildren(card.content.cloneNode(true));
    tip.querySelectorAll("[data-since]").forEach((n) => { n.textContent = elapsed(Number(n.dataset.since)); });
  } else tip.textContent = text;
  tip.classList.toggle("card", !!card);
  tipOwner = el;
  tip.classList.add("show");
  const box = el.getBoundingClientRect();
  const left = Math.min(Math.max(8, box.left + box.width / 2 - tip.offsetWidth / 2),
                        document.documentElement.clientWidth - tip.offsetWidth - 8);
  const above = box.top - tip.offsetHeight - 8;
  tip.classList.toggle("below", above < 0);
  tip.style.left = `${left + window.scrollX}px`;
  tip.style.top = `${(above < 0 ? box.bottom + 8 : above) + window.scrollY}px`;
}

function hideTip() { tip.classList.remove("show"); tipOwner = null; }

const TIPPED = `[data-tip], [data-tip-card], ${TRUNCATING}`;
for (const [on, off] of [["mouseover", "mouseout"], ["focusin", "focusout"]]) {
  document.addEventListener(on, (event) => {
    const el = event.target.closest(TIPPED);
    if (el) showTip(el);
  });
  document.addEventListener(off, (event) => {
    // moving within the element (onto its own text) keeps the tip
    if (!(tipOwner && event.relatedTarget && tipOwner.contains(event.relatedTarget))) hideTip();
  });
}
// A hover card under the pointer follows its row's refresh (the old element is gone after the swap)
document.addEventListener("htmx:afterSettle", () => {
  if (!tipOwner || tipOwner.isConnected) return;
  const hovered = [...document.querySelectorAll(":hover")].pop();
  const el = hovered && hovered.closest("[data-tip-card]");
  if (el) showTip(el); else hideTip();
});
document.addEventListener("scroll", hideTip, { passive: true });

// Guided form (New run → Evergreen Device IDs): a question is shown only while its data-when
// applies ("name=value name=value | …" – all of a group, any group). Hidden questions are disabled,
// so they are not submitted; a hidden option never stays selected. The server checks again.
function showQuestions(form) {
  // Answers can hide questions that hide others – repeat until nothing changes. Values are read
  // from the inputs themselves (FormData skips disabled ones, i.e. answers hidden a moment ago).
  for (let pass = 0; pass < 5; pass++) {
    const values = {};
    form.querySelectorAll("input:checked, input[type=number], select").forEach((input) => {
      if (!input.closest("[data-when][hidden]")) values[input.name] = input.value;
    });
    const before = [...form.querySelectorAll("[data-when]")].map((el) => el.hidden).join();
    form.querySelectorAll("[data-when]").forEach((el) => {
      const parent = el.parentElement.closest("[data-when]");
      const show = !(parent && parent.hidden) && el.dataset.when.split("|").some((group) =>
        group.trim().split(/\s+/).every((cond) => {
          const [name, value] = cond.split("=");
          return values[name] === value;
        }));
      el.hidden = !show;
      // the element itself may be the input (the inline count) – disable it too, so it is not submitted
      [el, ...el.querySelectorAll("input, select")].filter((n) => n.matches("input, select"))
        .forEach((input) => { input.disabled = !show; });
    });
    if ([...form.querySelectorAll("[data-when]")].map((el) => el.hidden).join() === before) return;
  }
}

function applyGuide(form) {
  showQuestions(form);
  // Only once the questions are settled: a hidden option must not stay selected.
  for (let pass = 0; pass < 5; pass++) {
    let moved = false;
    form.querySelectorAll('[role="radiogroup"]').forEach((group) => {
      const inputs = [...group.querySelectorAll("input")];
      const checked = inputs.find((i) => i.checked);
      const first = inputs.find((i) => !i.disabled);
      if (checked && checked.disabled && first) {
        first.checked = true;
        moved = true;
      }
    });
    if (!moved) return;
    showQuestions(form);
  }
}
document.querySelectorAll("form[data-guide]").forEach((form) => {
  form.addEventListener("change", () => applyGuide(form));
  applyGuide(form);
});

// Countdowns (UC-8 tiles: the TrustEdge agent's next connect) – the server renders the target time, the browser ticks.
// Also right after htmx swaps a polled tile in, so the fresh tile never shows its placeholder.
function tickCountdowns() {
  for (const el of document.querySelectorAll("[data-until]")) {
    const left = Math.round((Date.parse(el.dataset.until) - Date.now()) / 1000);
    el.textContent = left > 0 ? `next connect in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "connecting any moment";
  }
}
setInterval(tickCountdowns, 1000);
document.addEventListener("htmx:afterSwap", tickCountdowns);
document.addEventListener("DOMContentLoaded", tickCountdowns);

// Minion wall (from 11 devices): counter chips filter, a click on a cell
// opens that device's tile in the side panel (same actions as a tile). Cells stay plain <use> elements – classes only.
// A tile's certificates (wall panel or large tile) open their detail view in the same panel.
// tile: URL of the tile to show above the detail, null to show none, undefined to keep the one shown
function openPanel(certs, tile) {
  const panel = document.getElementById("side-panel");
  const tileBox = panel.querySelector(".panel-tile");
  const certsBox = panel.querySelector(".panel-certs");
  panel.hidden = false;
  if (tile !== undefined) tileBox.replaceChildren();  // the old tile must not keep polling
  if (tile) htmx.ajax("GET", tile, { target: tileBox });  // htmx swaps the inner content by default
  certsBox.replaceChildren();  // a device without certificates answers 404 – nothing of the previous one stays
  htmx.ajax("GET", certs, { target: certsBox });
  // The device's DTM log below (Advanced use cases; others answer 404 and the box stays empty)
  const logBox = panel.querySelector(".panel-log");
  if (logBox && certs !== panel.dataset.certs) {
    logBox.replaceChildren();
    watchLog(certs.replace(/\/certificates$/, "/log"));
  }
  panel.dataset.certs = certs;
  panel.dataset.sig = certSig(certs);
}

// The tile showing these certificates (the panel's own first) – its data-sig lists the serials it knows
function certSig(certs) {
  const boxes = [...document.querySelectorAll("[data-certs]")].filter((b) => b.dataset.certs === certs);
  const box = boxes.find((b) => b.closest("#side-panel")) || boxes[0];
  return box ? box.dataset.sig || "" : "";
}

// The panel is kept across swaps (hx-preserve): once its device holds another certificate (a renewal), the
// detail view is loaded again, so its picker lists the new one
document.addEventListener("htmx:afterSettle", () => {
  const panel = document.getElementById("side-panel");
  if (!panel || panel.hidden || !panel.dataset.certs) return;
  const sig = certSig(panel.dataset.certs);
  if (!sig || sig === panel.dataset.sig) return;
  panel.dataset.sig = sig;
  htmx.ajax("GET", panel.dataset.certs, { target: panel.querySelector(".panel-certs") });
});

function openDevice(cell) {
  const wall = cell.closest(".wall");
  wall.querySelector("use.selected")?.classList.remove("selected");
  cell.classList.add("selected");
  const device = `/runs/${wall.dataset.run}/devices/${encodeURIComponent(cell.dataset.n)}`;
  openPanel(`${device}/certificates`, `${device}/tile?i=${cell.dataset.i}`);
}

function openCertificates(box) {
  const inPanel = box.closest("#side-panel") !== null;
  // A second click on the device already shown changes nothing – reloading would flicker and lose the pick
  const panel = document.getElementById("side-panel");
  if (panel && !panel.hidden && panel.dataset.certs === box.dataset.certs && panel.querySelector("#cert-detail")) return;
  if (!inPanel) document.querySelector(".wall use.selected")?.classList.remove("selected");
  openPanel(box.dataset.certs, inPanel ? undefined : null);
}

// The device log looks live: reloaded every few seconds while the panel shows it and the page is visible.
// Failsafe – a failed or slow answer keeps what is shown and the next round tries again; one request at a time.
const LOG_EVERY_MS = 5000;
let logTimer = null;
let logUrl = null;

function watchLog(url) {
  clearTimeout(logTimer);
  logUrl = url;
  refreshLog(url, true);
}

async function refreshLog(url, first) {
  const box = document.querySelector("#side-panel .panel-log");
  if (!box || url !== logUrl) return;  // closed or another device meanwhile
  if (first || !document.hidden) {
    try {
      const response = await fetch(first ? url : `${url}?refresh=1`, { signal: AbortSignal.timeout(10000) });
      // 200: the new log; 204: DTM did not answer this time – keep the shown one; 404: no log for this device
      // the server's own HTML, swapped by htmx like every other partial
      if (url === logUrl && response.status === 200) htmx.swap(box, await response.text(), { swapStyle: htmx.config.defaultSwapStyle });
      if (response.status === 404) return;
    } catch {
      // network error or timeout – the next round tries again
    }
  }
  if (url === logUrl) logTimer = setTimeout(() => refreshLog(url, false), LOG_EVERY_MS);
}

function closePanel() {
  const panel = document.getElementById("side-panel");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.querySelector(".panel-tile").replaceChildren();  // its tile must not keep polling
  panel.querySelector(".panel-certs").replaceChildren();
  panel.querySelector(".panel-log")?.replaceChildren();
  clearTimeout(logTimer);  // its log must not keep polling
  logUrl = null;
  delete panel.dataset.certs;
  document.querySelector(".wall use.selected")?.classList.remove("selected");
}

document.addEventListener("click", (event) => {
  // Close first: the panel itself carries data-certs (the certificates it shows)
  if (event.target.closest("[data-panel-close]")) return closePanel();
  const cell = event.target.closest(".wall use[data-n]");
  if (cell) return openDevice(cell);
  const certs = event.target.closest("[data-certs]");
  if (certs) return openCertificates(certs);
  const chip = event.target.closest(".wall-chip");
  if (!chip) return;
  const wall = chip.closest(".card").querySelector(".wall");
  const on = chip.getAttribute("aria-pressed") !== "true";
  chip.parentElement.querySelectorAll(".wall-chip").forEach((c) => c.setAttribute("aria-pressed", "false"));
  chip.setAttribute("aria-pressed", String(on));
  if (on) wall.dataset.filter = chip.dataset.filter; else delete wall.dataset.filter;
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closePanel();
  if (event.key === "Enter" && event.target.matches("[data-certs]")) openCertificates(event.target);
});

// While a batch issues (the card is polled) or a device starts or finishes (the card is swapped out of band), the
// wall pops the cells whose state changed and keeps the counter filter picked.
let wallBefore = null;
function keepWall(event) {
  const target = event.detail.target;
  if (target.id !== "devices" || !target.querySelector(".wall")) return;
  const cells = [...target.querySelectorAll(".wall use")];
  wallBefore = {
    cells: cells.map((cell) => cell.getAttribute("class").replace(/ ?\b(pop|selected)\b/g, "")),
    filter: target.querySelector(".wall").dataset.filter,
    selected: cells.findIndex((cell) => cell.classList.contains("selected")),
  };
}
document.addEventListener("htmx:beforeSwap", keepWall);
document.addEventListener("htmx:oobBeforeSwap", keepWall);
document.addEventListener("htmx:afterSettle", () => {
  if (!wallBefore) return;
  const { cells, filter, selected } = wallBefore;
  wallBefore = null;
  const wall = document.querySelector("#devices .wall");
  if (!wall) return;
  wall.querySelectorAll("use").forEach((cell, i) => {
    if (cells[i] !== undefined && cells[i] !== cell.getAttribute("class")) cell.classList.add("pop");
    if (i === selected) cell.classList.add("selected");
  });
  const chip = filter && document.querySelector(`#devices .wall-chip[data-filter="${filter}"]`);
  if (chip) {
    wall.dataset.filter = filter;
    chip.setAttribute("aria-pressed", "true");
  }
});

// Timeline Debug toggle: every API call and heartbeat, full height – remembered in this browser only
function applyDebug(on) {
  for (const card of document.querySelectorAll(".timeline-card")) {
    card.classList.toggle("debug", on);
    card.querySelector("[data-debug-toggle]")?.setAttribute("aria-pressed", String(on));
  }
}
function storedDebug() {
  try { return localStorage.getItem("timelineDebug") === "1"; } catch { return false; }
}
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-debug-toggle]");
  if (!button) return;
  const on = !button.closest(".timeline-card").classList.contains("debug");
  try { localStorage.setItem("timelineDebug", on ? "1" : "0"); } catch { /* private window: this page only */ }
  applyDebug(on);
});
document.addEventListener("DOMContentLoaded", () => applyDebug(storedDebug()));
document.addEventListener("htmx:afterSwap", () => applyDebug(storedDebug()));

// Use-case tiles: a tile bound to another platform than the selected connection is greyed out
document.querySelectorAll(".conn-select select").forEach((select) => {
  select.addEventListener("change", () => {
    const hosts = Object.fromEntries(select.dataset.hosts.trim().split(/\s+/).map((pair) => pair.split("=")));
    select.form.querySelectorAll(".tile[data-platform]").forEach((tile) => {
      const off = tile.dataset.platform !== hosts[select.value];
      const slot = tile.querySelector(".tile-foot > span");
      tile.classList.toggle("unavailable", off);
      slot.querySelector("button").disabled = off;
      if (off) slot.dataset.tip = `Select a connection to ${tile.dataset.platform} above`;
      else delete slot.dataset.tip;
    });
  });
});

// A progress card marked .overlay covers the result's overview exactly (absolute, measured here – CSP allows no
// inline styles from the server). Without an overview on the page it stays an ordinary card in the flow.
function placeOverlay() {
  const card = document.querySelector(".progress-card.overlay");
  if (!card) return;
  const overview = document.getElementById("overview");
  if (!overview) { card.classList.remove("overlay"); return; }
  const parent = card.offsetParent || document.body;
  const box = overview.getBoundingClientRect();
  const origin = parent.getBoundingClientRect();
  Object.assign(card.style, { top: `${box.top - origin.top + parent.scrollTop}px`,
    left: `${box.left - origin.left + parent.scrollLeft}px`, width: `${box.width}px`, height: `${box.height}px` });
  card.classList.add("placed");
}
document.addEventListener("DOMContentLoaded", placeOverlay);
// afterSwap: placed before the browser paints the polled card – no blink every second
document.addEventListener("htmx:afterSwap", placeOverlay);
document.addEventListener("htmx:afterSettle", placeOverlay);
window.addEventListener("resize", placeOverlay);


// Root CA → issuing CA: the root picks which intermediates are offered (each option names its root in data-root)
function filterIssuing(rootSelect) {
  const issuing = document.getElementById(rootSelect.dataset.filters);
  if (!issuing) return;
  let first = null;
  for (const option of issuing.options) {
    option.hidden = option.dataset.root !== rootSelect.value;
    option.disabled = option.hidden;
    if (!option.hidden && !first) first = option;
  }
  if (issuing.selectedOptions[0]?.hidden && first) issuing.value = first.value;
}
document.addEventListener("change", (event) => {
  if (event.target.matches("select[data-filters]")) filterIssuing(event.target);
});
document.addEventListener("DOMContentLoaded", () => document.querySelectorAll("select[data-filters]").forEach(filterIssuing));
