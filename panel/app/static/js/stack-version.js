(function () {
  function selectedStack(form) {
    var stackInput = form.querySelector("[data-stack-select]");
    var family = form.querySelector("[data-family-choice]:checked");
    if (family && stackInput) {
      var active = null;
      form.querySelectorAll("[data-variant-field]").forEach(function (field) {
        var mine = field.getAttribute("data-variant-field") === family.value;
        var select = field.querySelector("select");
        if (mine) active = select;
        // A family with one stack needs no framework choice.
        field.hidden = !mine || select.options.length < 2;
      });
      if (!active) return null;
      var chosen = active.options[active.selectedIndex];
      stackInput.value = chosen.value;
      return chosen;
    }
    if (stackInput && stackInput.options) {
      return stackInput.options[stackInput.selectedIndex];
    }
    return null;
  }

  function parseAppVersions(opt) {
    var raw = opt.getAttribute("data-app-versions") || "[]";
    try {
      var parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed
        .map(function (entry) {
          if (!entry || !entry.id) return null;
          return {
            id: String(entry.id),
            php: (entry.php || []).map(String),
          };
        })
        .filter(Boolean);
    } catch (e) {
      return [];
    }
  }

  function syncVersionField(form) {
    var versionField = form.querySelector("[data-version-field]");
    var versionSelect = form.querySelector("[data-version-select]");
    var versionLabel = form.querySelector("[data-version-label]");
    if (!versionField || !versionSelect) return;

    var opt = selectedStack(form);
    if (!opt) return;
    var versions = (opt.getAttribute("data-versions") || "")
      .split(",")
      .map(function (v) {
        return v.trim();
      })
      .filter(Boolean);
    var def = opt.getAttribute("data-default") || "";
    var eol = (opt.getAttribute("data-eol") || "").split(",");
    var apps = parseAppVersions(opt);

    versionSelect.innerHTML = "";
    if (!versions.length) {
      versionField.hidden = true;
      versionSelect.removeAttribute("required");
      versionSelect.value = "";
      return;
    }

    versions.forEach(function (v) {
      var o = document.createElement("option");
      o.value = v;
      o.textContent = eol.indexOf(v) === -1 ? v : v + " (end of life)";
      if (v === def) o.selected = true;
      versionSelect.appendChild(o);
    });
    if (!def && versions.length) versionSelect.selectedIndex = versions.length - 1;
    versionField.hidden = false;
    versionSelect.setAttribute("required", "required");
    if (versionLabel) {
      var runtimeLabel = opt.getAttribute("data-runtime-label") || "";
      if (runtimeLabel) {
        versionLabel.textContent = runtimeLabel;
      } else if (apps.length) {
        versionLabel.textContent = "PHP version";
      } else {
        versionLabel.textContent = "Runtime version";
      }
    }
  }

  function syncAppVersionField(form) {
    var appField = form.querySelector("[data-app-version-field]");
    var appSelect = form.querySelector("[data-app-version-select]");
    var appLabel = form.querySelector("[data-app-version-label]");
    if (!appField || !appSelect) return;

    var opt = selectedStack(form);
    if (!opt) return;
    var apps = parseAppVersions(opt);
    var defApp = opt.getAttribute("data-default-app") || "";
    var label = opt.getAttribute("data-app-label") || "App version";
    var versionSelect = form.querySelector("[data-version-select]");
    var php = versionSelect ? versionSelect.value : "";

    appSelect.innerHTML = "";
    if (!apps.length) {
      appField.hidden = true;
      appSelect.removeAttribute("required");
      appSelect.value = "";
      return;
    }

    var compatible = apps.filter(function (a) {
      return !php || a.php.indexOf(php) !== -1;
    });
    if (!compatible.length) {
      appField.hidden = true;
      appSelect.removeAttribute("required");
      appSelect.value = "";
      return;
    }

    compatible.forEach(function (a) {
      var o = document.createElement("option");
      o.value = a.id;
      var appEol = (opt.getAttribute("data-app-eol") || "").split(",");
      o.textContent = appEol.indexOf(a.id) === -1 ? a.id : a.id + " (end of life)";
      if (a.id === defApp) o.selected = true;
      appSelect.appendChild(o);
    });
    if (!appSelect.value && compatible.length) {
      var prefer = compatible.find(function (a) {
        return a.id === defApp;
      });
      appSelect.value = prefer ? prefer.id : compatible[0].id;
    }
    if (appLabel) appLabel.textContent = label;
    appField.hidden = false;
    appSelect.setAttribute("required", "required");
  }

  function syncWordpressFields(form) {
    var wpFields = form.querySelector("[data-wordpress-fields]");
    var wpPass = form.querySelector("[data-wp-pass]");
    var stack = selectedStack(form);
    if (!stack || !wpFields) return;
    var isWp = stack.value === "wordpress";
    wpFields.hidden = !isWp;
    if (wpPass) {
      if (isWp) {
        wpPass.removeAttribute("disabled");
        wpPass.setAttribute("required", "required");
      } else {
        wpPass.removeAttribute("required");
        wpPass.setAttribute("disabled", "disabled");
        wpPass.value = "";
      }
    }
  }

  function syncLaravelFields(form) {
    var laravelFields = form.querySelector("[data-laravel-fields]");
    var stack = selectedStack(form);
    if (!stack || !laravelFields) return;
    laravelFields.hidden = stack.value !== "laravel";
  }

  document.querySelectorAll("[data-version-form]").forEach(function (form) {
    var stackSelect = form.querySelector("[data-stack-select]");
    if (!stackSelect) return;
    function syncStack() {
      syncVersionField(form);
      syncAppVersionField(form);
      syncWordpressFields(form);
      syncLaravelFields(form);
    }
    if (stackSelect.tagName === "SELECT") {
      stackSelect.addEventListener("change", syncStack);
    }
    form.querySelectorAll("[data-family-choice], [data-variant-field] select").forEach(function (choice) {
      choice.addEventListener("change", syncStack);
    });
    var versionSelect = form.querySelector("[data-version-select]");
    if (versionSelect) {
      versionSelect.addEventListener("change", function () {
        syncAppVersionField(form);
      });
    }
    syncStack();
  });
})();
