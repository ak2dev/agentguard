// On small screens the documentation's navigation is one row that scrolls sideways (.doc-nav in
// global.css): start it with the current page in the middle. Only the row scrolls, never the page.
(function () {
  const list = document.querySelector(".doc-nav ul");
  const here = list && list.querySelector('a[aria-current="page"]');
  if (!here || list.scrollWidth <= list.clientWidth) return;
  const a = here.getBoundingClientRect(), box = list.getBoundingClientRect();
  list.scrollLeft += a.left + a.width / 2 - (box.left + box.width / 2);
})();
