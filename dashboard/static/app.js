/* Progressive enhancement only: every page works without this file (plain form posts). */
(function () {
  "use strict";

  // data-confirm="text": ask before submitting dangerous forms.
  document.addEventListener("click", function (e) {
    var el = e.target.closest("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) { e.preventDefault(); }
  });

  // Enhancement flag: elements with .js-only stay hidden until this file runs (no dead controls without JS).
  document.documentElement.classList.add("js");

  // ---- native <dialog>: [data-dialog-open="id"] opens, [data-dialog-close] closes, click on the backdrop closes ----
  document.addEventListener("click", function (e) {
    var opener = e.target.closest("[data-dialog-open]");
    if (opener) {
      var dlg = document.getElementById(opener.getAttribute("data-dialog-open"));
      if (dlg && typeof dlg.showModal === "function") { e.preventDefault(); dlg.showModal(); }
      return;
    }
    if (e.target.closest("[data-dialog-close]")) {
      var open = e.target.closest("dialog");
      if (open) { e.preventDefault(); open.close(); }
      return;
    }
    if (e.target.tagName === "DIALOG" && e.target.open) {   // click outside the dialog box = on the backdrop
      var r = e.target.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) { e.target.close(); }
    }
  });

  // On phones the sidebar is a scrollable tab bar: keep the current item visible.
  function centerCurrentNav() {
    var cur = document.querySelector(".side-nav .nav-item[aria-current]");
    if (!cur) { return; }
    var nav = cur.parentElement;
    nav.scrollLeft = cur.getBoundingClientRect().left - nav.getBoundingClientRect().left + nav.scrollLeft - (nav.clientWidth - cur.offsetWidth) / 2;
  }
  centerCurrentNav();

  // ---- in-page views: [data-views] > [data-view="id"], one visible at a time, chosen by location.hash.
  //      Without JavaScript every section is simply shown one after another (anchors still work). ----
  var viewsRoot = document.querySelector("[data-views]");
  if (viewsRoot) {
    var sections = [].slice.call(viewsRoot.children).filter(function (el) { return el.hasAttribute("data-view"); });
    if (sections.length) {
      var firstView = sections[0].getAttribute("data-view");
      var applyView = function (scroll) {
        var want = (location.hash || "").slice(1);
        if (!sections.some(function (s) { return s.getAttribute("data-view") === want; })) { want = firstView; }
        sections.forEach(function (s) { s.hidden = s.getAttribute("data-view") !== want; });
        // sidebar items and tabs that point at a view of THIS page
        [].forEach.call(document.querySelectorAll(".side-nav a, [data-view-tabs] a"), function (a) {
          var u = new URL(a.getAttribute("href"), location.href);
          if (u.pathname !== location.pathname) { return; }
          var key = u.hash ? u.hash.slice(1) : firstView;
          if (key === want) { a.setAttribute("aria-current", "page"); } else { a.removeAttribute("aria-current"); }
        });
        centerCurrentNav();
        if (scroll) { window.scrollTo(0, 0); }
      };
      window.addEventListener("hashchange", function () { applyView(true); });
      // A required field inside a hidden view would block saving silently. Show every view while the browser
      // validates (so its message appears), jump to the view of the first invalid field, then restore the choice.
      var viewsForm = viewsRoot.closest("form");
      if (viewsForm) {
        viewsForm.addEventListener("click", function (e) {
          var btn = e.target.closest("button");
          if (!btn || btn.type === "button" || btn.hasAttribute("data-preset")) { return; }
          sections.forEach(function (s) { s.hidden = false; });
          setTimeout(function () { applyView(false); }, 0);
        }, true);
      }
      viewsRoot.addEventListener("invalid", function (e) {
        var s = e.target.closest("[data-view]");
        if (s) { location.hash = "#" + s.getAttribute("data-view"); }
      }, true);
      applyView(false);
    }
  }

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
