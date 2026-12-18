const one = (selector) => document.querySelector(selector);
const all = (selector) => [...document.querySelectorAll(selector)];

one("select").onchange = (event) =>
  location.assign(event.target.value + location.hash);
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
