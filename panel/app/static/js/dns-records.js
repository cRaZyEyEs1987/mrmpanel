(function () {
  function showMessage(section, text, isError) {
    if (!section) return;
    var box = section.querySelector(".dns-records-flash");
    if (!box) {
      box = document.createElement("p");
      box.className = "alert dns-records-flash";
      var head = section.querySelector(".records-head");
      if (head && head.nextSibling) {
        section.insertBefore(box, head.nextSibling);
      } else {
        section.prepend(box);
      }
    }
    box.className = "alert dns-records-flash " + (isError ? "error" : "ok");
    box.textContent = text;
    clearTimeout(box._hideTimer);
    box._hideTimer = setTimeout(function () {
      box.remove();
    }, 4000);
  }

  function postFormData(form, formData) {
    return fetch(form.action, {
      method: "POST",
      body: formData || new FormData(form),
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    }).then(function (resp) {
      return resp.json().then(function (data) {
        return { resp: resp, data: data };
      });
    });
  }

  /* ---------- per-row edit mode ---------- */

  function enterEditMode(row) {
    if (row.classList.contains("editing")) return;
    row.classList.add("editing");

    var ttlCell = row.querySelector(".rec-ttl");
    var valueCell = row.querySelector(".rec-value");
    var ttlView = ttlCell ? ttlCell.querySelector(".rec-view") : null;
    var valueView = valueCell ? valueCell.querySelector(".rec-value-text") : null;
    var oldValue = row.querySelector(".dns-edit-form input[name=\"old_value\"]");
    oldValue = oldValue ? oldValue.value : "";

    if (ttlCell && !ttlCell.querySelector("input")) {
      var ttlInput = document.createElement("input");
      ttlInput.type = "number";
      ttlInput.min = "60";
      ttlInput.max = "86400";
      ttlInput.className = "dns-inline-ttl";
      ttlInput.setAttribute("aria-label", "TTL in seconds");
      ttlInput.title = "Seconds other servers may cache this record";
      ttlInput.value = ttlView ? ttlView.textContent.trim() : "3600";
      ttlCell.appendChild(ttlInput);
    }

    if (valueCell && !valueCell.querySelector("input")) {
      var valueInput = document.createElement("input");
      valueInput.type = "text";
      valueInput.required = true;
      valueInput.className = "dns-inline-value";
      valueInput.setAttribute("aria-label", "Record value");
      valueInput.value = valueView ? valueView.textContent : oldValue;
      valueCell.appendChild(valueInput);
    }

    var editForm = row.querySelector(".dns-edit-form");
    if (editForm) {
      editForm.querySelector(".dns-save-btn").hidden = false;
      editForm.querySelector(".dns-cancel-btn").hidden = false;
    }

    var first = valueCell ? valueCell.querySelector("input") : null;
    if (first) {
      first.focus();
      first.select();
    }
  }

  function exitEditMode(row, restore) {
    row.classList.remove("editing");
    var editForm = row.querySelector(".dns-edit-form");
    if (editForm) {
      editForm.querySelector(".dns-save-btn").hidden = true;
      editForm.querySelector(".dns-cancel-btn").hidden = true;
    }
    if (restore) {
      var valueInput = row.querySelector(".dns-inline-value");
      var valueView = row.querySelector(".rec-value-text");
      if (valueInput && valueView) valueInput.value = valueView.textContent;
      var ttlInput = row.querySelector(".dns-inline-ttl");
      var ttlView = row.querySelector(".rec-ttl .rec-view");
      if (ttlInput && ttlView) ttlInput.value = ttlView.textContent.trim();
    }
  }

  function handleSave(form) {
    var row = form.closest("tr");
    var section = form.closest(".dns-records");
    var saveBtn = form.querySelector(".dns-save-btn");
    var ttlInput = row ? row.querySelector(".dns-inline-ttl") : null;
    var valueInput = row ? row.querySelector(".dns-inline-value") : null;

    var formData = new FormData(form);
    formData.set("ttl", ttlInput ? ttlInput.value : "3600");
    formData.set("value", valueInput ? valueInput.value : "");

    if (saveBtn) {
      saveBtn.disabled = true;
      saveBtn.textContent = "Saving…";
    }

    postFormData(form, formData)
      .then(function (result) {
        if (!result.resp.ok || !result.data.ok) {
          throw new Error(result.data.error || "Save failed");
        }

        var newValue = valueInput ? valueInput.value : "";
        var newTtl = ttlInput ? ttlInput.value : "";
        var oldValueInput = form.querySelector('input[name="old_value"]');
        if (oldValueInput) oldValueInput.value = newValue;

        if (row) {
          var ttlView = row.querySelector(".rec-ttl .rec-view");
          if (ttlView) ttlView.textContent = newTtl;
          var valueView = row.querySelector(".rec-value-text");
          if (valueView) valueView.textContent = newValue;
          var deleteForm = row.querySelector(".dns-delete-form");
          if (deleteForm) {
            var deleteValue = deleteForm.querySelector('input[name="value"]');
            if (deleteValue) deleteValue.value = newValue;
          }
        }

        exitEditMode(row, false);
        if (saveBtn) {
          saveBtn.disabled = false;
          saveBtn.textContent = "Save";
        }
        showMessage(section, result.data.message || "Record updated", false);
      })
      .catch(function (err) {
        if (saveBtn) {
          saveBtn.disabled = false;
          saveBtn.textContent = "Save";
        }
        showMessage(section, err.message || "Save failed", true);
      });
  }

  function handleDelete(form) {
    var rtypeInput = form.querySelector('input[name="rtype"]');
    var rtype = rtypeInput ? rtypeInput.value : "record";
    var valueInput = form.querySelector('input[name="value"]');
    var value = valueInput ? valueInput.value : "";
    if (
      !window.confirm(
        "Delete this " + rtype + " record" + (value ? " (" + value + ")" : "") + "?"
      )
    ) {
      return;
    }

    var button = form.querySelector('button[type="submit"]');
    if (button) {
      button.disabled = true;
      button.textContent = "Deleting…";
    }

    var row = form.closest("tr");
    var section = form.closest(".dns-records");

    postFormData(form)
      .then(function (result) {
        if (!result.resp.ok || !result.data.ok) {
          throw new Error(result.data.error || "Delete failed");
        }
        if (row) {
          var tbody = row.parentElement;
          row.remove();
          if (tbody && !tbody.querySelector("tr")) {
            var empty = document.createElement("tr");
            empty.innerHTML =
              '<td colspan="5" class="muted">No records found in this zone.</td>';
            tbody.appendChild(empty);
          }
        }
        showMessage(section, result.data.message || "Record deleted", false);
      })
      .catch(function (err) {
        if (button) {
          button.disabled = false;
          button.textContent = "Delete";
        }
        showMessage(section, err.message || "Delete failed", true);
      });
  }

  /* ---------- add form: type-aware hints ---------- */

  var TYPE_HINTS = {
    A: { hint: "IPv4 address, e.g. 203.0.113.10", placeholder: "203.0.113.10" },
    AAAA: { hint: "IPv6 address, e.g. 2001:db8::10", placeholder: "2001:db8::10" },
    CNAME: { hint: "Another hostname this name should follow", placeholder: "target.example.com" },
    TXT: { hint: "Text data — paste verification tokens here as-is", placeholder: "v=spf1 … or a verification token" },
    SRV: { hint: "priority weight port target, e.g. 0 5 443 sip.example.com", placeholder: "0 5 443 target.example.com" },
    CAA: { hint: 'e.g. 0 issue "letsencrypt.org"', placeholder: '0 issue "letsencrypt.org"' },
  };

  function wireAddForm(section) {
    var form = section.querySelector(".dns-add-form");
    if (!form) return;
    var typeSelect = form.querySelector('select[name="rtype"]');
    var valueInput = form.querySelector('input[name="value"]');
    var hint = form.querySelector(".dns-type-hint");
    if (!typeSelect || !valueInput) return;

    function applyTypeHint() {
      var info = TYPE_HINTS[typeSelect.value] || TYPE_HINTS.A;
      if (hint) hint.textContent = info.hint;
      valueInput.placeholder = info.placeholder;
    }
    typeSelect.addEventListener("change", applyTypeHint);
    applyTypeHint();
  }

  /* ---------- wiring ---------- */

  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!(target instanceof HTMLElement)) return;

    if (target.classList.contains("dns-edit-toggle")) {
      event.preventDefault();
      var row = target.closest("tr");
      if (row) enterEditMode(row);
      return;
    }

    if (target.classList.contains("dns-cancel-btn")) {
      event.preventDefault();
      var cancelRow = target.closest("tr");
      if (cancelRow) exitEditMode(cancelRow, true);
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;

    if (form.classList.contains("dns-delete-form")) {
      event.preventDefault();
      handleDelete(form);
      return;
    }

    if (form.classList.contains("dns-edit-form")) {
      event.preventDefault();
      handleSave(form);
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") return;
    var target = event.target;
    if (!(target instanceof HTMLElement)) return;
    var row = target.closest("tr.editing");
    if (row) exitEditMode(row, true);
  });

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll(".dns-records").forEach(wireAddForm);
  });
})();
