// Adds "Generate" and "Show" under password fields marked data-genpass.
(function () {
  var LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

  function strongPassword() {
    var out = "", limit = 256 - (256 % LETTERS.length), bytes = new Uint8Array(64);
    while (out.length < 20) {
      crypto.getRandomValues(bytes);
      for (var i = 0; i < bytes.length && out.length < 20; i++) {
        if (bytes[i] < limit) out += LETTERS[bytes[i] % LETTERS.length];
      }
    }
    return out;
  }

  function link(text) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "linkish";
    b.textContent = text;
    return b;
  }

  document.querySelectorAll("input[data-genpass]").forEach(function (input) {
    var row = document.createElement("span"), note = document.createElement("span");
    var make = link("Generate"), show = link("Show");
    row.className = "genpass";
    note.className = "muted";
    make.addEventListener("click", function () {
      if (input.disabled) return;
      input.value = strongPassword();
      input.dispatchEvent(new Event("input", { bubbles: true }));
      note.textContent = "Save it now.";
      if (navigator.clipboard) {
        navigator.clipboard.writeText(input.value).then(function () {
          note.textContent = "Copied. Save it now.";
        }, function () {});
      }
    });
    show.addEventListener("click", function () {
      var hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      show.textContent = hidden ? "Hide" : "Show";
    });
    row.append(make, show, note);
    input.insertAdjacentElement("afterend", row);
  });
})();
