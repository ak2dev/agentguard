// Progressive enhancement for the standards tables on phones: an item can have more than a hundred
// rules, so a long list is folded to its first five (.fold in global.css, on phones only) with a
// button for the rest. Without JavaScript every rule is listed.
(function () {
  const FIRST = 5;
  for (const cell of document.querySelectorAll(".std-rows td.rules")) {
    const count = cell.querySelectorAll(".pill").length;
    if (count <= FIRST + 2) continue;
    const more = document.createElement("button");
    more.type = "button";
    more.className = "more-rules";
    const label = (open) => {
      more.textContent = open ? "Show fewer" : `All ${count} rules`;
      more.setAttribute("aria-expanded", String(open));
    };
    more.addEventListener("click", () => {
      const open = cell.classList.toggle("open");
      label(open);
      // closing a long list would leave the reader far below it
      if (!open && cell.getBoundingClientRect().top < 0) cell.closest("tr").scrollIntoView({ block: "start" });
    });
    label(false);
    cell.classList.add("fold");
    cell.append(more);
  }
})();
