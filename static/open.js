// Auto-submits the form_post into the OOS iframe and handles postMessage
// close/logout events coming from Office (per WOPI PostMessage contract).
(function () {
  "use strict";

  var form = document.getElementById("wopi-form");
  if (form) {
    // Submit once so the iframe navigates to the editor with the token in body.
    form.submit();
  }

  var script = document.currentScript || {};
  var mode = script.getAttribute ? script.getAttribute("data-mode") : "view";

  window.addEventListener("message", function (ev) {
    var origin = (script.dataset && script.dataset.oosOrigin) || "";
    // We cannot read oos_origin from data here; rely on host page policy.
    var data;
    try { data = typeof ev.data === "string" ? JSON.parse(ev.data) : ev.data; }
    catch (e) { return; }
    if (!data || !data.type) return;

    switch (data.type) {
      case "close":
      case "logout":
        window.location.href = "/";
        break;
      default:
        break;
    }
  }, false);
})();
