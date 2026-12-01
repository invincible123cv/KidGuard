/* Progressive enhancement only: every page works without this file (plain form posts). */
(function () {
  "use strict";

  // data-confirm="text": ask before submitting dangerous forms.
  document.addEventListener("click", function (e) {
    var el = e.target.closest("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) { e.preventDefault(); }
  });

  // ---- 7x48 schedule grid: click or drag to paint, presets fill the grid ----
  var grid = document.querySelector("[data-schedule-grid]");
  if (!grid) { return; }

  function box(day, slot) { return grid.querySelector('input[name="slot_' + day + "_" + slot + '"]'); }

  var painting = null;
  grid.addEventListener("pointerdown", function (e) {
    var cell = e.target.closest(".slot");
    if (!cell) { return; }
    var input = cell.querySelector("input");
    painting = !input.checked;
    input.checked = painting;
    e.preventDefault();
    if (grid.setPointerCapture) { try { grid.setPointerCapture(e.pointerId); } catch (_) { /* ignore */ } }
  });
  grid.addEventListener("pointermove", function (e) {
    if (painting === null) { return; }
    var el = document.elementFromPoint(e.clientX, e.clientY);
    var cell = el && el.closest ? el.closest(".slot") : null;
    if (cell) { cell.querySelector("input").checked = painting; }
  });
  function stop() { painting = null; }
  grid.addEventListener("pointerup", stop);
  grid.addEventListener("pointercancel", stop);
  // A mouse/touch click on a label would toggle the checkbox a second time; keyboard clicks (detail 0) must work.
  grid.addEventListener("click", function (e) {
    if (e.detail !== 0 && e.target.closest(".slot")) { e.preventDefault(); }
  });

  function fill(days, from, to, value) {
    days.forEach(function (d) {
      for (var i = 0; i < 48; i++) { var b = box(d, i); if (b) { b.checked = value ? true : (i >= from && i < to); } }
    });
  }
  var PRESETS = {
    all: function () { fill([0, 1, 2, 3, 4, 5, 6], 0, 48, true); },
    school_nights: function () { fill([0, 1, 2, 3, 4], 32, 40, false); },   // Mon-Fri 16:00-20:00
    weekend: function () { fill([5, 6], 16, 44, false); }                    // Sat-Sun 08:00-22:00
  };
  document.querySelectorAll("button.preset-btn").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      var fn = PRESETS[btn.getAttribute("data-preset")];
      if (fn) { e.preventDefault(); fn(); }   // with JS: only fill the grid; the parent still presses Save
    });
  });
})();
