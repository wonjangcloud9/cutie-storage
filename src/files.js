const $ = (id) => document.getElementById(id);
const ko = (localStorage.language || navigator.language).startsWith("ko");
const t = (en, kr) => (ko ? kr : en);
document.documentElement.lang = t("en", "ko");
if (ko)
  for (const el of document.querySelectorAll("[data-ko]"))
    el.textContent = el.dataset.ko;
$("lang").textContent = t("한국어", "EN");
$("lang").onclick = () => {
  localStorage.language = t("ko", "en");
  location.reload();
};
document.documentElement.classList.toggle("dark", localStorage.dark === "true");
$("theme").onclick = () =>
  (localStorage.dark = document.documentElement.classList.toggle("dark"));
$("endpoint").textContent = location.origin;
$("search").placeholder = t(
  "Filter by key prefix",
  "파일 이름 앞부분으로 검색",
);
function icon(kind) {
  const paths = {
    bucket:
      "M4 6C4 1 20 1 20 6S4 11 4 6ZM4 6L6 18C6 22 18 22 18 18L20 6M6 11Q12 15 18 11",
    connect: "M7 7L2 12L7 17M17 7L22 12L17 17M14 4L10 20",
    keys: "M14 4a5 5 0 1 1 -2 9L5 20H2V16L10 9A5 5 0 0 1 14 4ZM16 8h.2",
    traffic: "M3 20H21M6 16V11M12 16V4M18 16V8",
    folder:
      "M2 7Q2 4 5 4H10L13 7H20Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18ZM2 10H22",
    file: "M5 4Q5 2 7 2H14L19 7V20Q19 22 17 22H7Q5 22 5 20ZM14 2V8H19M9 12H15M9 16H13",
    picture:
      "M3 5Q3 3 5 3H19Q21 3 21 5V19Q21 21 19 21H5Q3 21 3 19ZM3 18L10 11L14 15L17 12L21 16M15 8h.5",
    removed: "M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0M6 6L18 18",
  };
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg"),
    path = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon " + kind);
  svg.setAttribute("aria-hidden", "true");
  for (const [key, value] of Object.entries({
    d: paths[kind],
    stroke: "currentColor",
    "stroke-width": "1.7",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
  }))
    path.setAttribute(key, value);
  svg.setAttribute("fill", "none");
  svg.append(path);
  return svg;
}
for (const id of ["keys", "traffic", "connect"]) $(id).prepend(icon(id));
const readOnly = document.body.dataset.readonly === "yes";
for (const id of ["upload", "drop", "create"]) $(id).hidden = readOnly;
let access,
  secret,
  bucket = "",
  prefix = "",
  cursor,
  versions = false,
  generation = 0,
  timer,
  urls = [];
const enc = new TextEncoder();
const hex = (buf) =>
  Array.from(new Uint8Array(buf), (n) => n.toString(16).padStart(2, "0")).join(
    "",
  );
const sha = async (data) => hex(await crypto.subtle.digest("SHA-256", data));
async function mac(key, value) {
  const k = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return crypto.subtle.sign("HMAC", k, enc.encode(value));
}
const escapePart = (s) =>
  encodeURIComponent(s).replace(
    /[!'()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
  );
function pathFor(b, key) {
  if (!b) return "/";
  if (!/^[a-z0-9][a-z0-9.-]+[a-z0-9]$/.test(b))
    throw Error(t("Invalid bucket name", "버킷 이름을 확인하세요"));
  if (key === undefined) return "/" + b;
  const parts = key.split("/");
  if (!key || parts.some((s) => s === "." || s === ".."))
    throw Error(
      t(
        "Use an SDK for dot segments or empty keys",
        "빈 키나 점 경로는 SDK로 처리하세요",
      ),
    );
  return "/" + b + "/" + parts.map(escapePart).join("/");
}
const xml = (s) => new DOMParser().parseFromString(s, "application/xml");
const val = (node, name) =>
  node.getElementsByTagName(name)[0]?.textContent || "";
// Path-style SigV4. Sign conditions as well as the payload. Never follow redirects.
async function s3(
  method,
  b,
  key,
  query = {},
  body = "",
  headers = {},
  expires = 0,
) {
  const path = pathFor(b, key);
  const stamp = new Date().toISOString().replace(/[-:]|\.\d{3}/g, "");
  const day = stamp.slice(0, 8),
    scope = day + "/us-east-1/s3/aws4_request";
  const credential = access + "/" + scope,
    algorithm = "AWS4-HMAC-SHA256";
  const digest = expires
    ? "UNSIGNED-PAYLOAD"
    : await sha(
        typeof body === "string" ? enc.encode(body) : await body.arrayBuffer(),
      );
  const h = { host: location.host, ...headers };
  if (expires)
    Object.assign(query, {
      "X-Amz-Algorithm": algorithm,
      "X-Amz-Credential": credential,
      "X-Amz-Date": stamp,
      "X-Amz-Expires": String(expires),
      "X-Amz-SignedHeaders": "host",
    });
  else
    Object.assign(h, { "x-amz-content-sha256": digest, "x-amz-date": stamp });
  const names = Object.keys(h).sort(),
    signed = names.join(";");
  const params = Object.entries(query)
    .map(([k, v]) => escapePart(k) + "=" + escapePart(v))
    .sort()
    .join("&");
  const canonical = [
    method,
    path,
    params,
    names.map((n) => n + ":" + h[n] + "\n").join(""),
    signed,
    digest,
  ].join("\n");
  let signing = enc.encode("AWS4" + secret);
  for (const part of scope.split("/")) signing = await mac(signing, part);
  const signature = hex(
    await mac(
      signing,
      [algorithm, stamp, scope, await sha(enc.encode(canonical))].join("\n"),
    ),
  );
  const url = location.origin + path + (params ? "?" + params : "");
  if (expires) return url + "&X-Amz-Signature=" + signature;
  delete h.host;
  h.authorization =
    algorithm +
    " Credential=" +
    credential +
    ", SignedHeaders=" +
    signed +
    ", Signature=" +
    signature;
  const r = await fetch(url, {
    method,
    headers: h,
    body: body || undefined,
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
  });
  if (!r.ok) {
    const doc = xml(await r.text());
    const hint =
      r.status === 403
        ? t(
            "Check keys, permissions and clock.",
            "키, 권한과 시스템 시간을 확인하세요.",
          )
        : r.status === 412
          ? t(
              "The destination exists or the file changed.",
              "대상이 이미 있거나 파일이 변경됐어요.",
            )
          : "";
    throw Error(
      [
        r.status,
        val(doc, "Code"),
        val(doc, "Message"),
        hint,
        r.headers.get("x-amz-request-id"),
      ]
        .filter(Boolean)
        .join(" · "),
    );
  }
  return r;
}
async function admin(route, method = "GET", data) {
  const auth = btoa(
    Array.from(enc.encode(access + ":" + secret), (x) =>
      String.fromCharCode(x),
    ).join(""),
  );
  const r = await fetch("/_cutie/" + route, {
    method,
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    headers: {
      authorization: "Basic " + auth,
      "content-type": "application/json",
    },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!r.ok) throw Error(r.status + " " + (await r.text()).slice(0, 300));
  return r;
}
function run(fn) {
  return async (event) => {
    event?.preventDefault();
    $("error").textContent = $("feedback").textContent = "";
    try {
      await fn(event);
    } catch (e) {
      const el = $("modal").open ? $("feedback") : $("error");
      el.textContent = e.message;
      el.scrollIntoView({ block: "nearest" });
    }
  };
}
function node(tag, text, cls = "") {
  const n = document.createElement(tag);
  n.textContent = text;
  n.className = cls;
  return n;
}
function button(text, fn, cls = "") {
  const n = node("button", text, cls);
  n.onclick = run(fn);
  return n;
}
const size = (n) =>
  n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KiB"
      : (n / 1048576).toFixed(1) + " MiB";
const detail = $("detail"),
  modal = $("modal");
function clean() {
  clearInterval(timer);
  urls.forEach((u) => URL.revokeObjectURL(u));
  urls = [];
  detail.replaceChildren();
}
function show(title, ...items) {
  clean();
  $("title").textContent = title;
  detail.append(...items);
  $("feedback").textContent = "";
  modal.showModal();
}
modal.onclose = clean;
$("close").onclick = () => modal.close();
$("logout").onclick = () => location.reload();
window.addEventListener("pagehide", () => {
  secret = access = "";
  $("login").reset();
  clean();
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
$("login").onsubmit = run(async () => {
  if (!crypto.subtle)
    throw Error(
      t("Use HTTPS or localhost", "HTTPS 또는 localhost에서 열어주세요"),
    );
  access = $("access").value.trim();
  secret = $("secret").value;
  $("secret").value = "";
  try {
    await buckets();
  } catch (error) {
    access = secret = "";
    throw error;
  }
  $("login").hidden = true;
  $("workspace").hidden = $("logout").hidden = false;
  if (readOnly)
    $("notice").textContent = t("Read-only snapshot", "읽기 전용 스냅샷");
});
async function buckets(preferred) {
  const doc = xml(await (await s3("GET")).text());
  const names = Array.from(doc.getElementsByTagName("Bucket"), (n) =>
    val(n, "Name"),
  );
  $("buckets").replaceChildren(
    ...names.map((name) => {
      const entry = button(name, () => navigate(name, ""));
      entry.prepend(icon("bucket"));
      return entry;
    }),
  );
  await navigate(names.includes(preferred) ? preferred : names[0] || "", "");
}
async function navigate(name, folder) {
  bucket = name;
  prefix = folder;
  versions = false;
  $("search").value = "";
  for (const el of $("buckets").children)
    el.classList.toggle("selected", el.textContent === name);
  await list();
}
async function list(more = false) {
  const gen = ++generation,
    box = $("list");
  $("more").hidden = true;
  $("history").classList.toggle("selected", versions);
  $("path").replaceChildren();
  for (const id of ["upload", "history", "drop", "search"])
    $(id).hidden = !bucket || (readOnly && ["upload", "drop"].includes(id));
  if (!more) {
    $("usage").hidden = true;
    if (bucket) refreshUsage(bucket, gen);
  }
  if (!more) {
    cursor = {};
    box.replaceChildren();
    $("status").textContent = "";
    if (!bucket) {
      const empty = node("div", "", "empty");
      empty.append(
        document.querySelector("svg").cloneNode(true),
        node("h2", t("Your first bucket", "첫 버킷을 만들어 보세요")),
        node(
          "p",
          t(
            "A bucket keeps your files together.",
            "버킷에 파일을 모아 보관할 수 있어요.",
          ),
        ),
      );
      if (!readOnly)
        empty.append(
          button(t("Create bucket", "버킷 만들기"), create, "primary"),
        );
      box.append(empty);
      return;
    }
    box.append(
      row(t("Name", "이름"), t("Size", "크기"), t("Modified", "수정일")),
    );
  }
  $("path").append(button(bucket, () => navigate(bucket, "")));
  let path = "";
  for (const part of prefix.split("/").slice(0, -1)) {
    path += part + "/";
    const p = path;
    $("path").append(
      " / ",
      button(part || "∅", () => navigate(bucket, p)),
    );
  }
  const q = {
    prefix: prefix + $("search").value,
    "max-keys": "100",
    ...(versions ? { versions: "" } : { "list-type": "2", delimiter: "/" }),
    ...cursor,
  };
  const doc = xml(await (await s3("GET", bucket, undefined, q)).text());
  if (gen !== generation) return;
  const items = Array.from(doc.documentElement.children);
  items.sort(
    (a, b) =>
      Number(b.localName === "CommonPrefixes") -
      Number(a.localName === "CommonPrefixes"),
  );
  for (const item of items) {
    const type = item.localName;
    if (type === "CommonPrefixes") {
      const folder = val(item, "Prefix");
      box.append(
        row(
          folder.slice(prefix.length),
          "—",
          "",
          () => navigate(bucket, folder),
          "folder",
        ),
      );
    } else if (["Contents", "Version", "DeleteMarker"].includes(type)) {
      const key = val(item, "Key"),
        id = val(item, "VersionId"),
        deleted = type === "DeleteMarker",
        bytes = Number(val(item, "Size")),
        modified = new Date(val(item, "LastModified")).toLocaleString();
      const name =
        (key.slice(prefix.length) || key) +
        (versions
          ? " · " +
            (val(item, "IsLatest") === "true" ? t("Latest ", "최신 ") : "") +
            id
          : "");
      box.append(
        row(
          name,
          deleted ? t("Deleted", "삭제됨") : size(bytes),
          modified,
          () =>
            inspect(
              bucket,
              key,
              id,
              bytes,
              modified,
              deleted,
              val(item, "ETag"),
            ),
          deleted
            ? "removed"
            : /\.(png|jpg|jpeg|webp|gif|svg)$/i.test(key)
              ? "picture"
              : "file",
        ),
      );
    }
  }
  const next = val(doc, "NextContinuationToken"),
    marker = val(doc, "NextKeyMarker");
  cursor = versions
    ? {
        "key-marker": marker,
        "version-id-marker": val(doc, "NextVersionIdMarker"),
      }
    : { "continuation-token": next };
  $("more").hidden =
    val(doc, "IsTruncated") !== "true" || !(versions ? marker : next);
  if (box.children.length === 1)
    box.append(
      node("div", t("No matching files", "표시할 파일이 없어요"), "empty"),
    );
  $("status").textContent =
    t("Shown", "표시 항목") + " · " + box.querySelectorAll("button.row").length;
}
function row(name, bytes, date, fn, kind) {
  const n = fn ? button("", fn, "row") : node("div", "", "row");
  n.append(node("span", name), node("small", bytes), node("time", date));
  if (kind) n.firstChild.prepend(icon(kind));
  return n;
}
$("more").onclick = run(() => list(true));
$("refresh").onclick = run(() => (bucket ? list() : buckets()));
$("history").onclick = run(() => {
  versions = !versions;
  return list();
});
$("search").oninput = run(() => list());
async function create() {
  const b = prompt(
    t(
      "Bucket name · lowercase letters, numbers and hyphens",
      "버킷 이름 · 영문 소문자, 숫자, 하이픈",
    ),
  );
  if (!b) return;
  await s3("PUT", b);
  if (
    confirm(
      t(
        "Keep previous versions and recover deleted files? History uses extra storage.",
        "이전 버전을 보관하고 삭제한 파일을 복원할 수 있게 할까요? 저장 공간을 추가로 사용합니다.",
      ),
    )
  ) {
    try {
      await enableVersions(b);
    } catch (error) {
      await buckets(b);
      throw error;
    }
  }
  await buckets(b);
}
$("create").onclick = run(create);
$("upload").onclick = $("drop").onclick = () => $("picker").click();
$("picker").onchange = run(async () => {
  const files = Array.from($("picker").files);
  $("picker").value = "";
  await upload(files);
});
const main = document.querySelector("main");
main.ondragover = (e) => {
  e.preventDefault();
  if (!readOnly) main.classList.add("drag");
};
main.ondragleave = () => main.classList.remove("drag");
main.ondrop = run((e) => {
  main.classList.remove("drag");
  return upload(Array.from(e.dataTransfer.files));
});
async function multipart(b, key, file) {
  const stride = 8 * 1024 * 1024;
  if (file.size > 10000 * stride)
    throw Error(t("Over 10,000 parts", "파트 10,000개 초과"));
  const init = await s3("POST", b, key, { uploads: "" }, "", {
    "content-type": file.type || "application/octet-stream",
  });
  const uploadId = val(xml(await init.text()), "UploadId");
  if (!uploadId) throw Error("Missing UploadId");
  const parts = [];
  try {
    for (let offset = 0; offset < file.size; offset += stride) {
      const partNumber = parts.length + 1;
      $("notice").textContent =
        key + " · " + partNumber + " / " + Math.ceil(file.size / stride);
      const r = await s3(
        "PUT",
        b,
        key,
        { partNumber: String(partNumber), uploadId },
        file.slice(offset, offset + stride),
      );
      const tag = r.headers.get("etag");
      if (!tag || !/^"[a-fA-F0-9]+"$/.test(tag))
        throw Error("Invalid part ETag");
      parts.push(
        "<Part><PartNumber>" +
          partNumber +
          "</PartNumber><ETag>" +
          tag +
          "</ETag></Part>",
      );
    }
    const body =
      "<CompleteMultipartUpload>" +
      parts.join("") +
      "</CompleteMultipartUpload>";
    const result = xml(
      await (
        await s3("POST", b, key, { uploadId }, body, {
          "content-type": "application/xml",
          "if-none-match": "*",
        })
      ).text(),
    );
    if (!val(result, "ETag"))
      throw Error(val(result, "Code") || "Missing completion ETag");
  } catch (error) {
    try {
      await s3("DELETE", b, key, { uploadId });
    } catch {
      throw Error(
        error.message +
          " · " +
          t("Check incomplete uploads", "미완료 업로드를 확인하세요"),
      );
    }
    throw error;
  }
}
async function upload(files) {
  if (readOnly || !bucket || !files.length) return;
  const b = bucket,
    folder = prefix,
    failed = [];
  let done = 0;
  for (const file of files) {
    $("notice").textContent =
      b +
      " / " +
      folder +
      file.name +
      " · " +
      (done + failed.length + 1) +
      " / " +
      files.length;
    try {
      if (file.size > 32 * 1024 * 1024)
        await multipart(b, folder + file.name, file);
      else
        await s3("PUT", b, folder + file.name, {}, file, {
          "if-none-match": "*",
          "content-type": file.type || "application/octet-stream",
        });
      done++;
    } catch (e) {
      failed.push(file.name + " · " + e.message);
    }
  }
  $("notice").textContent =
    t("Uploaded", "업로드 완료") + " " + done + " / " + files.length;
  if (b === bucket && prefix === folder) {
    $("search").value = "";
    await list();
  }
  if (failed.length) throw Error(failed.join(" / "));
}
function inspect(b, key, id, bytes, date, deleted, etag) {
  const q = () => (id ? { versionId: id } : {});
  const actions = node("div", "", "tools");
  show(
    key,
    node("code", [date, size(bytes), id, etag].filter(Boolean).join("\n")),
    actions,
  );
  if (deleted) {
    detail.append(
      node(
        "p",
        t(
          "Select an earlier version to restore it.",
          "이전 버전을 선택해 복원하세요.",
        ),
      ),
    );
    return;
  }
  const target = node("div", "");
  detail.append(target);
  async function getBlob() {
    const response = await s3(
      "GET",
      b,
      key,
      q(),
      "",
      etag ? { "if-match": etag } : {},
    );
    return response.blob();
  }
  function local(blob) {
    const url = URL.createObjectURL(blob);
    urls.push(url);
    return url;
  }
  actions.append(
    button(
      t("Download", "다운로드"),
      async () => {
        const blob = await getBlob();
        if (!target.isConnected) return;
        const a = node("a", "");
        a.href = local(blob);
        a.download = key.split("/").pop() || "file";
        a.click();
      },
      "primary",
    ),
    button(t("Share", "공유"), () => {
      const select = node("select", "");
      for (const [n, label] of [
        [300, t("5 minutes", "5분")],
        [3600, t("1 hour", "1시간")],
        [86400, t("1 day", "하루")],
      ])
        select.add(new Option(label, n));
      const result = node("textarea", "");
      result.readOnly = true;
      result.rows = 5;
      target.replaceChildren(
        node(
          "p",
          t(
            "Anyone with this URL can read the file until expiry.",
            "만료 전까지 링크가 있는 누구나 읽을 수 있어요.",
          ),
        ),
        select,
        button(t("Create link", "링크 만들기"), async () => {
          result.value = await s3(
            "GET",
            b,
            key,
            q(),
            "",
            {},
            Number(select.value),
          );
          result.select();
        }),
        result,
        button(t("Copy", "복사"), () =>
          navigator.clipboard.writeText(result.value),
        ),
      );
    }),
  );
  if (bytes <= 32 * 1024 * 1024)
    actions.append(
      button(t("Preview", "미리보기"), async () => {
        const blob = await getBlob();
        if (!target.isConnected) return;
        const type = blob.type.split(";")[0];
        const tag = {
          "image/png": "img",
          "image/jpeg": "img",
          "image/webp": "img",
          "image/gif": "img",
          "video/mp4": "video",
          "video/webm": "video",
          "application/pdf": "iframe",
        }[type];
        if (typeof tag === "string") {
          const media = node(tag, "");
          media.controls = true;
          if (tag === "iframe") media.setAttribute("sandbox", "");
          media.src = local(blob);
          target.replaceChildren(media);
        } else if (type.startsWith("text/") || type === "application/json")
          target.replaceChildren(
            node("pre", await blob.slice(0, 65536).text()),
          );
        else
          throw Error(
            t("Download to view this format", "다운로드해서 확인하세요"),
          );
      }),
    );
  if (id && bytes <= 32 * 1024 * 1024)
    actions.append(
      button(t("Compare with current", "현재 파일과 비교"), async () => {
        const current = await s3("HEAD", b, key);
        if (Number(current.headers.get("content-length")) > 32 * 1024 * 1024)
          throw Error("32 MiB limit");
        const latest = await s3("GET", b, key, {}, "", {
          "if-match": current.headers.get("etag"),
        });
        const left = await sha(await (await getBlob()).arrayBuffer()),
          right = await sha(await latest.arrayBuffer());
        target.replaceChildren(
          node(
            "strong",
            left === right
              ? t("Identical bytes", "파일 내용이 같아요")
              : t("Different bytes", "파일 내용이 달라요"),
          ),
          node(
            "code",
            "SHA-256\n" +
              id +
              " · " +
              left +
              "\n" +
              t("Current", "현재") +
              " · " +
              right,
          ),
        );
      }),
    );
  if (readOnly) return;
  if (id)
    actions.append(
      button(t("Restore copy", "사본 복원"), async () => {
        const dest = prompt(
          t("Restore to an unused key", "비어 있는 키로 복원"),
          key,
        );
        if (!dest) return;
        const r = await s3("PUT", b, dest, {}, "", {
          "x-amz-copy-source": pathFor(b, key) + "?versionId=" + escapePart(id),
          "if-none-match": "*",
        });
        const doc = xml(await r.text());
        if (val(doc, "Code")) throw Error(val(doc, "Code"));
        modal.close();
        await navigate(b, prefix);
      }),
    );
  else
    actions.append(
      button(
        t("Delete", "삭제"),
        async () => {
          const state = xml(
            await (await s3("GET", b, undefined, { versioning: "" })).text(),
          );
          const warning =
            val(state, "Status") === "Enabled"
              ? t("Create a delete marker?", "삭제 마커를 추가할까요?")
              : t(
                  "This may permanently remove the file. Continue?",
                  "영구 삭제될 수 있어요. 계속할까요?",
                );
          if (!etag || !confirm(warning + "\n" + b + "/" + key)) return;
          await s3("DELETE", b, key, {}, "", { "if-match": etag });
          modal.close();
          await list();
        },
        "danger",
      ),
    );
}
$("keys").onclick = run(async () => {
  const users = (await (await admin("admin/users")).json()).users;
  show(
    t("Access keys", "접근 키"),
    node(
      "p",
      t(
        "New keys require a security profile. Scope is limited to the selected bucket.",
        "키 발급에는 보안 프로필이 필요하며 선택한 버킷에만 권한을 부여합니다.",
      ),
    ),
  );
  for (const user of users) {
    const panel = node("div", "", "panel");
    panel.append(
      node(
        "code",
        [user.name, user.role, user.buckets.join(", "), user.access_key].join(
          "\n",
        ),
      ),
    );
    if (!readOnly)
      panel.append(
        button(
          t("Revoke", "폐기"),
          async () => {
            if (!confirm(t("Revoke key for ", "키 폐기 · ") + user.name + "?"))
              return;
            await admin("admin/users/" + escapePart(user.name), "DELETE");
            panel.remove();
          },
          "danger",
        ),
      );
    detail.append(panel);
  }
  if (!bucket || readOnly) return;
  const role = node("select", "");
  for (const r of ["reader", "writer"]) role.add(new Option(r, r));
  detail.append(
    node("strong", bucket + " "),
    role,
    button(
      t("Issue key", "키 발급"),
      async () => {
        const name = prompt(t("User name", "사용자 이름"));
        if (!name || !/^[-_a-zA-Z0-9]+$/.test(name)) return;
        const record = await (
          await admin("admin/users/" + name, "PUT", {
            role: role.value,
            buckets: [bucket],
          })
        ).json();
        show(
          t("Save now · shown once", "지금 저장하세요 · 한 번만 표시됩니다"),
          node("code", record.access_key + "\n" + record.secret_key),
        );
      },
      "primary",
    ),
  );
});
$("traffic").onclick = run(async () => {
  const out = node("div", "");
  show(
    t("S3 traffic", "S3 요청 통계"),
    node(
      "p",
      t(
        "Since startup · updates every 5 seconds",
        "기동 이후 누적 · 5초 간격 갱신",
      ),
    ),
    out,
  );
  const update = async () => {
    const raw = await (await admin("metrics")).text(),
      counts = {};
    for (const [, status, n] of raw.matchAll(
      /^cutie_s3_request_duration_seconds_count\{operation="[^"]+",status="([^"]+)"\} (\d+)/gm,
    ))
      counts[status] = (counts[status] || 0) + Number(n);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    out.replaceChildren(
      node("h2", total.toLocaleString() + " " + t("requests", "건")),
    );
    for (const [name, n] of Object.entries(counts)) {
      const bar = node("div", "", "bar");
      bar.style.width = (100 * n) / Math.max(1, total) + "%";
      out.append(node("strong", name + " · " + n.toLocaleString()), bar);
    }
  };
  await update();
  if (out.isConnected) timer = setInterval(run(update), 5000);
});
$("connect").onclick = () => {
  const b = bucket || "cutie-demo",
    url = location.origin,
    code = node("pre", "");
  const examples = {
    Python: `import boto3
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url="${url}", region_name="us-east-1", config=Config(s3={"addressing_style":"path"}))
print(s3.list_objects_v2(Bucket="${b}"))`,
    JavaScript: `import { S3Client, ListObjectsV2Command } from "@aws-sdk/client-s3";
const s3 = new S3Client({ endpoint: "${url}", region: "us-east-1", forcePathStyle: true });
console.log(await s3.send(new ListObjectsV2Command({ Bucket: "${b}" })));`,
    Java: `var s3 = software.amazon.awssdk.services.s3.S3Client.builder()
    .endpointOverride(java.net.URI.create("${url}"))
    .region(software.amazon.awssdk.regions.Region.US_EAST_1)
    .forcePathStyle(true).build();
System.out.println(s3.listObjectsV2(r -> r.bucket("${b}")));`,
    Go: `// AWS SDK for Go v2 · config, aws, service/s3
ctx := context.Background()
cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
if err != nil { panic(err) }
client := s3.NewFromConfig(cfg, func(o *s3.Options) {
    o.BaseEndpoint = aws.String("${url}")
    o.UsePathStyle = true
})
result, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("${b}")})
if err != nil { panic(err) }
fmt.Println(result.Contents)`,
  };
  code.textContent = examples.Python;
  show(
    t("Connect", "연결 코드"),
    node("p", "AWS_ACCESS_KEY_ID · AWS_SECRET_ACCESS_KEY"),
    ...Object.keys(examples).map((k) =>
      button(k, () => (code.textContent = examples[k])),
    ),
    code,
    button(t("Copy", "복사"), () =>
      navigator.clipboard.writeText(code.textContent),
    ),
  );
};

async function enableVersions(b) {
  const body =
    '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>';
  const checksum = await crypto.subtle.digest("SHA-256", enc.encode(body));
  await s3("PUT", b, undefined, { versioning: "" }, body, {
    "content-type": "application/xml",
    "x-amz-checksum-sha256": btoa(
      String.fromCharCode(...new Uint8Array(checksum)),
    ),
  });
}
async function refreshUsage(b, gen) {
  // Quotas are only visible to administrators. S3 browsing still works without them.
  let data;
  try {
    data = (await (await admin("admin/quotas")).json()).buckets.find(
      (item) => item.bucket === b,
    );
  } catch {
    return;
  }
  if (!data || gen !== generation) return;
  const box = $("usage");
  box.replaceChildren(
    node("strong", size(data.used_bytes)),
    node(
      "small",
      data.quota_bytes
        ? "/ " + size(data.quota_bytes)
        : t("used · no quota", "사용 중 · 할당량 미설정"),
    ),
  );
  if (data.quota_bytes) {
    const meter = node("progress", "");
    meter.max = data.quota_bytes;
    meter.value = data.used_bytes;
    meter.setAttribute("aria-label", t("Usage", "사용량"));
    box.append(meter);
  }
  if (!readOnly)
    box.append(
      button(
        t("Bucket settings", "버킷 설정"),
        async () => {
          const state =
            val(
              xml(
                await (
                  await s3("GET", b, undefined, { versioning: "" })
                ).text(),
              ),
              "Status",
            ) || "Off";
          show(b, node("p", t("Versioning", "버전 관리") + " · " + state));
          if (state !== "Enabled")
            detail.append(
              button(t("Enable versioning", "버전 관리 켜기"), async () => {
                if (
                  !confirm(
                    t(
                      "History uses additional disk space. Enable?",
                      "버전 보관에 디스크 공간이 추가로 필요합니다. 켤까요?",
                    ),
                  )
                )
                  return;
                await enableVersions(b);
                modal.close();
                await list();
              }),
            );
          const input = node("input", "");
          input.type = "number";
          input.min = "1";
          input.placeholder = "MiB";
          if (data.quota_bytes)
            input.value = Math.ceil(data.quota_bytes / 1048576);
          const path = "admin/quotas/" + escapePart(b);
          detail.append(
            node("p", t("Storage limit (MiB)", "저장 한도 (MiB)")),
            input,
            button(t("Save limit", "한도 저장"), async () => {
              const bytes = Number(input.value) * 1048576;
              if (!Number.isSafeInteger(bytes) || bytes <= 0)
                throw Error(t("Enter a positive limit", "양수로 입력하세요"));
              await admin(path, "PUT", { bytes });
              modal.close();
              await list();
            }),
          );
          if (data.quota_bytes)
            detail.append(
              button(t("Remove limit", "한도 해제"), async () => {
                if (!confirm(t("Remove limit?", "한도를 해제할까요?"))) return;
                await admin(path, "DELETE");
                modal.close();
                await list();
              }),
            );
        },
        "plain",
      ),
    );
  box.hidden = false;
}
