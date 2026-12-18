const one = (selector) => document.querySelector(selector);
const all = (selector) => [...document.querySelectorAll(selector)];

one("select").onchange = (event) =>
  location.assign(event.target.value + location.hash);
one("#motion").onclick = (event) => {
  const paused = document.documentElement.classList.toggle("paused");
  event.target.setAttribute("aria-pressed", String(paused));
  event.target.textContent = paused ? "▶" : "Ⅱ";
};

const art = one(".art");
art.onpointermove = (event) => {
  const rect = art.getBoundingClientRect();
  art.style.setProperty(
    "--rx",
    (0.5 - (event.clientY - rect.top) / rect.height) * 16 + "deg",
  );
  art.style.setProperty(
    "--ry",
    ((event.clientX - rect.left) / rect.width - 0.5) * 20 + "deg",
  );
};
art.onpointerleave = () => art.removeAttribute("style");

const sections = all("section");
const links = all("nav a");
function updateProgress() {
  const height = document.documentElement.scrollHeight - innerHeight;
  one("#progress").style.transform = "scaleX(" + scrollY / height + ")";
  const current =
    scrollY >= height - 1
      ? sections.at(-1)
      : sections
          .filter((section) => section.getBoundingClientRect().top <= 140)
          .at(-1) || sections[0];
  links.forEach((link) =>
    link.classList.toggle("active", link.hash === "#" + current.id),
  );
}
addEventListener("scroll", updateProgress, { passive: true });
addEventListener("resize", updateProgress);
updateProgress();

for (const tab of all(".tabs button")) {
  tab.onclick = () => {
    for (const item of all(".tabs button")) {
      item.setAttribute("aria-pressed", String(item === tab));
      document.getElementById(item.dataset.id).hidden = item !== tab;
    }
  };
}
const { copy, copied } = document.body.dataset;
for (const block of all("pre")) {
  const button = document.createElement("button");
  const code = block.querySelector("code");
  button.textContent = copy;
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = copied;
    } catch {
      getSelection().selectAllChildren(code);
      button.textContent = "Ctrl / ⌘ + C";
    }
    setTimeout(() => (button.textContent = copy), 1800);
  };
  block.append(button);
}

const operations = all("#api tbody tr");
function filter() {
  const query = one("input").value.trim().toLowerCase();
  let matches = 0;
  for (const row of operations) {
    row.hidden = !row.cells[0].textContent.toLowerCase().includes(query);
    if (!row.hidden) matches++;
  }
  one("output").textContent = matches + " / " + operations.length;
  one("#api .scroll").scrollTop = 0;
}
one("input").oninput = filter;
filter();
