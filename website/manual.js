const search = one("#contents input");
const anchors = all("#contents .toc a");
const headings = anchors.map((a) => document.getElementById(a.hash.slice(1)));
search.oninput = () => {
  const query = search.value.toLowerCase().trim();
  for (const link of all(".directory a,.toc a")) {
    link.hidden = !link.textContent.toLowerCase().includes(query);
  }
  one("#contents").scrollTop = search.offsetTop;
};
let current;
function update() {
  const span = document.documentElement.scrollHeight - innerHeight;
  one("#progress").style.transform =
    "scaleX(" + scrollY / Math.max(span, 1) + ")";
  const active = headings.findLastIndex(
    (h) => h.getBoundingClientRect().top <= 150,
  );
  if (active === current) return;
  anchors[current]?.classList.remove("active");
  current = active;
  anchors[current]?.classList.add("active");
  if (one("html").lang !== "ko")
    one(".notice").hash = anchors[current]?.hash || "";
}
addEventListener("scroll", update, { passive: true });
update();
one("select").onchange = (event) => {
  const anchor =
    anchors[current]?.hash ||
    (location.hash === "#contents" ? "#contents" : "");
  location.assign(event.target.value + anchor);
};
