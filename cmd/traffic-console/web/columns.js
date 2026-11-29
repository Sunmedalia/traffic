'use strict';

// List column widths: a layout preference like the detail width. A dragged
// column keeps its width in a --col-<name> property on the table; unset columns
// size themselves and the URL takes the rest.

const COLUMN_MIN = 40;
const URL_MIN = 120;

// fitColumns returns the widths to show for the dragged ones: narrowed, the
// widest first, while they and the other columns leave the URL too little of
// the available width, for example beside an open detail.
function fitColumns(widths, others, available) {
  const shown = { ...widths };
  let excess = others + URL_MIN - available;
  for (const width of Object.values(shown)) excess += width;
  while (excess > 0) {
    const names = Object.keys(shown).filter((name) => shown[name] > COLUMN_MIN).sort((a, b) => shown[b] - shown[a]);
    if (!names.length) break;
    const next = names.length > 1 ? shown[names[1]] : COLUMN_MIN;
    const cut = Math.min(Math.ceil(excess), Math.max(1, shown[names[0]] - next), shown[names[0]] - COLUMN_MIN);
    shown[names[0]] -= cut;
    excess -= cut;
  }
  return shown;
}

function bindColumns(table, wrap) {
  const grips = [...table.querySelectorAll('.col-grip')];
  const columns = {};
  try {
    const stored = JSON.parse(saved('column-widths', '{}')) || {};
    for (const grip of grips) {
      const width = Math.round(Number(stored[grip.dataset.col]));
      if (width >= COLUMN_MIN) columns[grip.dataset.col] = width;
    }
  } catch (_) { /* a damaged preference falls back to automatic widths */ }
  const widthOf = (grip) => grip.parentElement.getBoundingClientRect().width; // 0 while hidden
  const visible = () => grips.filter((grip) => widthOf(grip) > 0);
  let shown = {};
  const layout = () => {
    for (const grip of grips) {
      if (!columns[grip.dataset.col]) table.style.removeProperty('--col-' + grip.dataset.col);
    }
    const widths = {};
    let others = 0;
    for (const grip of visible()) {
      const name = grip.dataset.col;
      if (columns[name]) widths[name] = columns[name];
      else others += widthOf(grip);
    }
    shown = fitColumns(widths, others, wrap.clientWidth);
    for (const [name, width] of Object.entries(shown)) table.style.setProperty('--col-' + name, width + 'px');
  };
  // The list gets narrower beside a detail, and automatic columns follow the page.
  const observer = new ResizeObserver(layout);
  observer.observe(wrap);
  for (const grip of grips) observer.observe(grip.parentElement);

  // A column is at least 40px and leaves the URL 120px. Where the list already
  // has less, a column still keeps its width.
  const setColumn = (grip, width, from) => {
    let others = 0;
    for (const other of visible()) {
      if (other !== grip) others += widthOf(other);
    }
    const limit = Math.max(COLUMN_MIN, from, wrap.clientWidth - others - URL_MIN);
    const next = Math.floor(Math.max(COLUMN_MIN, Math.min(limit, width)));
    if (Math.abs(next - widthOf(grip)) < 1) return; // no room: keep the dragged widths as they are
    // Start from the layout on screen, so narrowing this column does not let
    // another one grow back under the pointer.
    Object.assign(columns, shown);
    columns[grip.dataset.col] = next;
    layout();
  };
  const saveColumns = () => save('column-widths', JSON.stringify(columns));
  for (const grip of grips) {
    let start = 0, startWidth = 0, moved = false;
    grip.addEventListener('pointerdown', (event) => {
      if (event.button !== 0) return;
      event.preventDefault();
      grip.setPointerCapture(event.pointerId);
      grip.classList.add('dragging');
      document.body.classList.add('col-resizing');
      start = event.clientX;
      startWidth = widthOf(grip);
      moved = false;
    });
    grip.addEventListener('pointermove', (event) => {
      if (!grip.classList.contains('dragging') || !moved && event.clientX === start) return;
      moved = true;
      setColumn(grip, startWidth + event.clientX - start, startWidth);
    });
    const release = () => {
      if (!grip.classList.contains('dragging')) return;
      grip.classList.remove('dragging');
      document.body.classList.remove('col-resizing');
      if (moved) saveColumns();
    };
    grip.addEventListener('pointerup', release);
    grip.addEventListener('pointercancel', release);
    grip.addEventListener('dblclick', () => {
      delete columns[grip.dataset.col];
      layout();
      saveColumns();
    });
    grip.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      event.stopPropagation(); // the list's own arrow keys move the selection
      const step = event.shiftKey ? 40 : 10;
      const width = widthOf(grip);
      setColumn(grip, width + (event.key === 'ArrowLeft' ? -step : step), width);
      saveColumns();
    });
  }
}
