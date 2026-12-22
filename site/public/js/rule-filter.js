// Progressive enhancement for the rule catalog: filter rows as you type. A family with no
// matching rule goes with its heading. The page is fully usable without JavaScript.
(function () {
  var host = document.getElementById("rule-filter-host");
  var input = document.getElementById("rule-filter");
  var none = document.getElementById("rule-filter-none");
  if (!host || !input) return;
  host.hidden = false;
  var sections = [].slice.call(document.querySelectorAll("table.rules-table")).map(function (t) { return t.closest("section"); });
  input.addEventListener("input", function () {
    var q = input.value.trim().toLowerCase(), first = null;
    sections.forEach(function (section) {
      var rows = section.querySelectorAll("tbody tr"), left = 0;
      for (var i = 0; i < rows.length; i++) {
        var hay = rows[i].getAttribute("data-search") || "";
        var miss = q !== "" && hay.indexOf(q) === -1;
        rows[i].classList.toggle("hidden", miss);
        if (!miss) left++;
      }
      section.classList.toggle("hidden", left === 0);
      if (left && !first) first = section;
    });
    if (none) none.hidden = Boolean(first);
    // on phones the field stays on screen: typing from far down the list goes back to its start
    var top = (first || none || host).getBoundingClientRect().top - host.offsetHeight;
    if (getComputedStyle(host).position === "sticky" && top < 0) scrollBy({ top: top, behavior: "instant" });
  });
})();
