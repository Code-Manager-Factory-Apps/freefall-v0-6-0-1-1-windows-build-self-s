(function () {
  "use strict";

  // Tab switching for Trust Guide
  var tabButtons = document.querySelectorAll(".tab-btn[data-tab]");
  var tabPanels = document.querySelectorAll(".tab-panel[data-panel]");

  tabButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.getAttribute("data-tab");
      tabButtons.forEach(function (b) {
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      tabPanels.forEach(function (panel) {
        panel.classList.toggle("active", panel.getAttribute("data-panel") === target);
      });
    });
  });

  // Copy buttons
  document.querySelectorAll(".copy-btn[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-copy-target");
      var el = document.getElementById(id);
      if (!el) return;
      var text = el.textContent;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var prev = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = prev; }, 1500);
        });
      }
    });
  });

  // Kit file inspector
  var kitButtons = document.querySelectorAll(".kit-btn[data-kit-path]");
  var previewCode = document.getElementById("kit-preview-code");
  var previewLabel = document.getElementById("kit-preview-label");
  var previewDownload = document.getElementById("kit-download-link");

  function loadKitFile(path, label) {
    if (!previewCode || !previewLabel || !previewDownload) return;
    previewLabel.textContent = label;
    previewDownload.setAttribute("href", path);
    previewDownload.setAttribute("download", label.split("/").pop());

    fetch(path)
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.text();
      })
      .then(function (txt) {
        previewCode.textContent = txt;
      })
      .catch(function () {
        previewCode.textContent =
          "# Unable to fetch inline over file:// protocol.\n" +
          "# Use the 'Open / Download File' link above to view: " + path;
      });
  }

  kitButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      kitButtons.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      loadKitFile(btn.getAttribute("data-kit-path"), btn.getAttribute("data-kit-label"));
    });
  });

  if (kitButtons.length > 0) {
    loadKitFile(
      kitButtons[0].getAttribute("data-kit-path"),
      kitButtons[0].getAttribute("data-kit-label")
    );
  }
})();
