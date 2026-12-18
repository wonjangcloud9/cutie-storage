# Documentation development

Edit the four translations in `content.py` together. Shared commands and README layout live in `build.py`. The site reads the operation matrix from [the SDK inventory](../docs/s3.md). For changes to SDK coverage, update the inventory and review the translated counts together.

From the repository root, run the following with Python 3.10 or later.

```sh
python3 -m pip install -r website/requirements.txt
python3 website/build.py
python3 -m http.server 4188 --bind 127.0.0.1 --directory target/pages
```

Open [the local guide](http://127.0.0.1:4188/). Check the language selector, copy buttons, operation filter and reduced motion setting. Commit the generated root README files with their sources. The site output in `target/pages` stays untracked.

For the initial deployment, select GitHub Actions as the Pages source in the repository settings. The [Pages workflow](../.github/workflows/pages.yml) checks generated files on pull requests and publishes from main. Run it manually on main after enabling Pages if needed. For a fork, update the repository and site URLs in `build.py`.

## Maintaining the manuals

All Markdown files under `docs/` are rendered as static HTML. Register a new file and its localized directory titles in `manuals.py`. Translation catalogs in `translations/` map Korean source strings to English, Simplified Chinese and Japanese. The initial translations are machine-assisted. Review operational instructions against the Korean source.

Run `python3 -c 'from website.manuals import sources; print(len(sources()))'` with `PYTHONPATH=website` to count unique source strings. Add missing entries to all three catalogs before building. Circled numbers represent links, formatted spans or inline code. Each must appear once in the translation, in the position appropriate to the target language. Fenced examples are preserved except for translated comments. The builder checks placeholders, catalog coverage and internal heading references. It does not call a translation service.
