// Runs before the page paints, so a saved light/dark choice never flashes the other theme.
(function () {
  "use strict";
  try {
    var saved = window.localStorage.getItem("beldex-watchdog-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (err) {
    // Storage can be unavailable (private mode); the page then follows the system theme.
  }
})();
