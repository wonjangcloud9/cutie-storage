"""Extract translatable text without exposing executable examples to translation."""

import json
import re
from collections import Counter
from hashlib import sha256
from html import escape
from pathlib import Path
from posixpath import normpath
from urllib.parse import unquote, urlsplit

from content import COPY, LANGUAGES
from markdown_it import MarkdownIt
from markdown_it.token import Token

MD = MarkdownIt("commonmark", {"html": False}).enable("table")
MARKS = (
    "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳㉑㉒㉓㉔㉕㉖㉗㉘㉙㉚㉛㉜㉝㉞㉟㊱㊲㊳㊴㊵㊶㊷㊸㊹㊺㊻㊼㊽㊾㊿"
)
KOREAN = re.compile("[가-힣]")
COMMENT = re.compile(r"(?m)(^\s*# |  # )([^\n]*[가-힣][^\n]*)")


def technical_terms(text):
    """Preserve bare configuration names and binary sizes outside code spans."""
    pattern = r"CUTIE_[A-Z_0-9]+|[a-z]+(?:_[a-z]+)+|\d+\s*(?:MiB|GiB|KiB)"
    return Counter(term.replace(" ", "") for term in re.findall(pattern, text))


def transform(children, translate):
    parts, atoms = [], []
    it = iter(children)
    for token in it:
        if token.type in ("text", "softbreak"):
            parts.append(token.content if token.type == "text" else " ")
            continue
        group = [token]
        if token.nesting == 1:
            nested = []
            for end in it:
                if end.type == token.type.replace("_open", "_close"):
                    break
                nested.append(end)
            group += transform(nested, translate) + [end]
        parts.append(MARKS[len(atoms)])
        atoms.append(group)
    source = "".join(parts)
    if not KOREAN.search(source):
        value = source
    else:
        value = translate(source)
    result = []
    for piece in re.split(f"([{MARKS}])", value):
        if piece:
            result.extend(
                atoms[MARKS.index(piece)]
                if piece in MARKS
                else [Token("text", "", 0, content=piece)]
            )
    return result


def localize(tokens, translate):
    for t in tokens:
        if t.type == "inline":
            t.children = transform(t.children, translate)
        if t.type == "fence":
            t.content = COMMENT.sub(lambda m: m[1] + translate(m[2]), t.content)


def sources():
    strings = {}
    for path in sorted(Path("docs").glob("*.md")):
        localize(MD.parse(path.read_text()), lambda s: strings.setdefault(s, s))
    return strings


# The titles also serve as the directory and the previous/next controls.
TITLES = {
    "guide.ko": ["Operations guide", "运维指南", "운영 가이드", "運用ガイド"],
    "adoption": [
        "Deployment checklist",
        "部署验收清单",
        "온프레미스 도입 점검표",
        "導入チェックリスト",
    ],
    "offline": [
        "Air-gapped installation and recovery",
        "离线安装与恢复演练",
        "폐쇄망 설치와 복구 리허설",
        "閉域網への導入と復旧訓練",
    ],
    "compatibility": [
        "S3 compatibility and prerequisites",
        "S3 兼容性与前提条件",
        "S3 호환성과 적용 조건",
        "S3 互換性と前提条件",
    ],
    "s3": [
        "SDK operation matrix",
        "SDK 操作验证表",
        "SDK 작업별 검증 목록",
        "SDK 操作別の検証結果",
    ],
    "bucket-controls": ["Bucket controls", "存储桶管理", "버킷 관리", "バケット管理"],
    "versions": [
        "Versioning and deletion recovery",
        "版本控制与删除恢复",
        "버전 관리와 삭제 복구",
        "バージョニングと削除後の復元",
    ],
    "security": [
        "Security profiles",
        "安全配置",
        "보안 프로필",
        "セキュリティプロファイル",
    ],
    "sealed-versions": [
        "Restore selected encrypted versions",
        "从加密副本恢复指定版本",
        "암호화 사본에서 지정 버전 복구",
        "暗号化したコピーから指定バージョンを復元",
    ],
    "standby": [
        "Standby server recovery",
        "备用服务器恢复",
        "대기 서버 복구",
        "待機サーバーの復旧",
    ],
    "replication": [
        "Replicate version history",
        "复制版本历史",
        "버전 이력 복제",
        "バージョン履歴の複製",
    ],
    "stripe": [
        "stripe-v1 file engine",
        "stripe-v1 文件引擎",
        "stripe-v1 파일 엔진",
        "stripe-v1 ファイルエンジン",
    ],
    "stripe-features": [
        "stripe-v1 · S3 applications",
        "stripe-v1 · S3 应用验证",
        "stripe-v1 · S3 앱 검증",
        "stripe-v1 · S3 アプリの検証",
    ],
    "stripe-identity": [
        "stripe-v1 · Authentication and OIDC",
        "stripe-v1 · 身份验证与 OIDC",
        "stripe-v1 · 인증과 OIDC",
        "stripe-v1 · 認証と OIDC",
    ],
    "stripe-events": [
        "stripe-v1 · Logs, events and archives",
        "stripe-v1 · 日志、通知与归档",
        "stripe-v1 · 로그, 알림과 보관",
        "stripe-v1 · ログ、通知、アーカイブ",
    ],
    "stripe-network": [
        "stripe-v1 · Network shards",
        "stripe-v1 · 网络分片存储",
        "stripe-v1 · 네트워크 조각 저장소",
        "stripe-v1 · ネットワーク上のシャード",
    ],
    "stripe-cluster": [
        "stripe-v1 · Clusters and failure tests",
        "stripe-v1 · 集群与故障测试",
        "stripe-v1 · 분산 구성과 장애 시험",
        "stripe-v1 · 分散構成と障害試験",
    ],
    "kubernetes": [
        "Kubernetes · Autoscaled gateways",
        "Kubernetes · 网关自动扩缩",
        "Kubernetes · 게이트웨이 자동 확장",
        "Kubernetes · ゲートウェイの自動スケール",
    ],
    "roadmap": [
        "Roadmap and test history",
        "路线图与测试历史",
        "로드맵과 시험 이력",
        "ロードマップと試験履歴",
    ],
}
SEARCH = [
    "Find a guide or section",
    "搜索指南或章节",
    "문서 또는 섹션 검색",
    "ガイド・セクションを検索",
]
NOTICE = [
    "Machine translation. Check the Korean source before running operational procedures.",
    "本页为机器翻译。执行运维操作前，请核对韩语原文。",
    "한국어 원문",
    "機械翻訳です。運用手順を実行する前に韓国語の原文をご確認ください。",
]


def filename(key, lang):
    return f"{key.removesuffix('.ko')}-{lang}.html"


def headings(tokens):
    slugs = {}
    for i, t in enumerate(tokens):
        if t.type != "heading_open":
            continue
        raw = "".join(c.content for c in tokens[i + 1].children)
        base = re.sub(r"[^\w -]", "", raw.lower()).replace(" ", "-")
        slug = base
        n = 0
        while slug in slugs:
            n += 1
            slug = f"{base}-{n}"
        anchor = "s-" + sha256(slug.encode()).hexdigest()[:12]
        t.attrSet("id", anchor)
        slugs[slug] = anchor
    return slugs


def rewrite(tokens, key, lang, anchors, repo):
    for t in tokens:
        for c in t.children or []:
            if c.type != "link_open":
                continue
            url = urlsplit(c.attrGet("href"))
            if url.scheme or url.netloc:
                continue
            target = Path(url.path).stem if url.path else key
            if target in anchors:
                href = filename(target, lang)
                if url.fragment:
                    slug = unquote(url.fragment)
                    if slug not in anchors[target]:
                        raise ValueError((key, target, slug))
                    else:
                        href += "#" + anchors[target][slug]
            else:
                href = repo + "/blob/main/" + normpath("docs/" + url.path)
                if url.fragment:
                    href += "#" + url.fragment
            c.attrSet("href", href)


def render_manuals(out, repo):
    if set(TITLES) != {p.stem for p in Path("docs").glob("*.md")}:
        raise ValueError("Update the guide directory in manuals.py")
    raw = {key: Path(f"docs/{key}.md").read_text() for key in TITLES}
    anchors = {key: headings(MD.parse(source)) for key, source in raw.items()}
    for i, (lang, (_, _, home)) in enumerate(LANGUAGES.items()):
        translations = (
            json.loads(Path(f"website/translations/{lang}.json").read_text())
            if lang != "ko"
            else {}
        )

        def translate(s, lang=lang, translations=translations):
            if lang == "ko":
                return s
            result = translations[s]
            if (
                not result
                or KOREAN.search(result)
                or technical_terms(s) - technical_terms(result)
                or sorted(re.findall(f"[{MARKS}]", s))
                != sorted(re.findall(f"[{MARKS}]", result))
            ):
                raise ValueError(f"Invalid {lang} translation for {s[:80]}")
            return result

        for idx, (key, source) in enumerate(raw.items()):
            tokens = MD.parse(source)
            headings(tokens)
            localize(tokens, translate)
            rewrite(tokens, key, lang, anchors, repo)
            toc = []
            for n, t in enumerate(tokens):
                if t.type == "heading_open" and t.tag != "h1":
                    label = escape("".join(c.content for c in tokens[n + 1].children))
                    toc.append(
                        f'<a class="{t.tag}" href="#{t.attrGet("id")}">{label}</a>'
                    )
            body = MD.renderer.render(tokens, MD.options, {})
            options = "".join(
                f'<option value="{filename(key, code)}"{" selected" if code == lang else ""}>{name}</option>'
                for code, (name, _, _) in LANGUAGES.items()
            )
            directory = "".join(
                f'<a href="{filename(k, lang)}" {"aria-current=page" if k == key else ""}>{v[i]}</a>'
                for k, v in TITLES.items()
            )
            adjacent = "".join(
                f'<a href="{filename(k, lang)}">{arrow} {TITLES[k][i]}</a>'
                for j, arrow in [(idx - 1, "←"), (idx + 1, "→")]
                if 0 <= j < len(TITLES)
                for k in [list(TITLES)[j]]
            )
            original = (
                filename(key, "ko")
                if lang != "ko"
                else f"{repo}/blob/main/docs/{key}.md"
            )
            title = TITLES[key][i]
            html = f'''<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Cutie Storage</title>
<link rel="icon" href="mark.svg"><link rel="stylesheet" href="style.css"><link rel="stylesheet" href="manual.css">
<script defer src="common.js"></script><script defer src="manual.js"></script></head>
<body data-copy="{COPY["copy"][i]}" data-copied="{COPY["copied"][i]}">
<header><div class="wrap">
<a class="brand" href="{home}"><img src="mark.svg" width="34" height="34" alt="">Cutie Storage</a>
<a class="label" href="{home}#more">{COPY["more"][i]}</a>
<div class="tools"><select aria-label="Language">{options}</select><a href="#contents" aria-label="{COPY["more"][i]}">☰</a></div>
</div><div id="progress"></div></header>
<main class="wrap reader">
<div id="contents">
<a class="back" href="{home}#more">← {COPY["more"][i]}</a>
<input type="search" aria-label="{SEARCH[i]}" placeholder="{SEARCH[i]}">
<div class="toc">{"".join(toc)}</div><div class="directory">{directory}</div>
</div>
<article>
<a class="notice" href="{original}">{NOTICE[i]} ↗</a>
{body}
<footer>{adjacent}</footer>
</article>
</main></body></html>'''
            (out / filename(key, lang)).write_text(html)
