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

  function postJson(form) {
    return fetch(form.action, {
      method: "POST",
      body: new FormData(form),
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    }).then(function (resp) {
      return resp.json().then(function (data) {
        return { resp: resp, data: data };
      });
    });
  }

  function handleDelete(form) {
    var rtypeInput = form.querySelector('input[name="rtype"]');
    var rtype = rtypeInput ? rtypeInput.value : "record";
    if (!window.confirm("Delete this " + rtype + " record?")) {
      return;
    }

    var button = form.querySelector('button[type="submit"]');
    if (button) {
      button.disabled = true;
      button.textContent = "Deleting…";
    }

    var row = form.closest("tr");
    var section = form.closest(".dns-records");

    postJson(form)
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

  function handleEdit(form) {
    var button = form.querySelector('button[type="submit"]');
    var section = form.closest(".dns-records");
    var row = form.closest("tr");
    var valueInput = form.querySelector('input[name="value"]');
    var ttlInput = form.querySelector('input[name="ttl"]');
    var oldValueInput = form.querySelector('input[name="old_value"]');

    if (button) {
      button.disabled = true;
      button.textContent = "Saving…";
    }

    postJson(form)
      .then(function (result) {
        if (!result.resp.ok || !result.data.ok) {
          throw new Error(result.data.error || "Save failed");
        }

        var newValue = valueInput ? valueInput.value : "";
        var newTtl = ttlInput ? ttlInput.value : "";
        if (oldValueInput) {
          oldValueInput.value = newValue;
        }
        if (row) {
          if (row.cells[2]) {
            row.cells[2].textContent = newTtl;
          }
          var deleteForm = row.querySelector(".dns-delete-form");
          if (deleteForm) {
            var deleteValue = deleteForm.querySelector('input[name="value"]');
            if (deleteValue) {
              deleteValue.value = newValue;
            }
          }
        }

        if (button) {
          button.disabled = false;
          button.textContent = "Saved";
          clearTimeout(button._resetTimer);
          button._resetTimer = setTimeout(function () {
            button.textContent = "Save";
          }, 1500);
        }
        showMessage(section, result.data.message || "Record updated", false);
      })
      .catch(function (err) {
        if (button) {
          button.disabled = false;
          button.textContent = "Save";
        }
        showMessage(section, err.message || "Save failed", true);
      });
  }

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
      handleEdit(form);
    }
  });
})();
