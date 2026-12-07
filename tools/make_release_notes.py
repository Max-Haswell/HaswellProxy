#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_release_notes.py — готовит описание релиза HaswellProxy.

Что делает:
  1. считает номер релиза: сколько релизов выпущено, такой и номер (v1, v2, v3…);
  2. собирает коммиты от предыдущего релиза до текущего;
  3. раскладывает их по разделам на русском, каждый пункт со ссылкой на коммит;
  4. пишет release_notes.md и (по флагу) outputs для GitHub Actions.

Примеры:
  python3 tools/make_release_notes.py --build-number 12 --out release_notes.md
  python3 tools/make_release_notes.py --version 7 --out notes.md --github-output
"""

import argparse
import os
import re
import subprocess
import sys

# Порядок важен: разделы идут в этом порядке, первый подходящий выигрывает.
CATEGORIES = [
    ("Добавлено", ("feat", "feature", "add", "new", "добав")),
    ("Исправлено", ("fix", "bug", "hotfix", "исправ", "почин", "устран")),
    ("Ускорено", ("perf", "speed", "ускор", "оптимиз")),
    ("Сборка и релизы", ("ci", "build", "workflow", "release", "сборк", "релиз")),
    ("Тесты", ("test", "тест")),
    ("Документация", ("docs", "doc", "readme", "докум")),
    ("Прочее", ()),
]

PREFIXES = ("feat", "feature", "fix", "hotfix", "bugfix", "docs", "doc", "ci",
            "build", "chore", "test", "tests", "perf", "refactor", "style")


def git(*args):
    """Выполняет git и возвращает stdout (пустая строка при ошибке)."""
    try:
        out = subprocess.run(
            ("git",) + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return out.stdout.decode("utf-8", "replace").strip()
    except Exception:
        return ""


def read_version(path="VERSION", fallback="0.0.0"):
    try:
        with open(path, encoding="utf-8") as f:
            value = f.read().strip()
    except OSError:
        return fallback
    return value or fallback


def previous_tag(current_tag):
    """Последний релизный тег, который есть в текущей истории."""
    tags = [t for t in git("tag", "--list", "v[0-9]*",
                           "--sort=-creatordate").splitlines() if t]
    for tag in tags:
        if tag == current_tag:
            continue
        # is-ancestor ничего не печатает, поэтому смотрим на код возврата
        if subprocess.run(
            ["git", "merge-base", "--is-ancestor", tag, "HEAD"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode == 0:
            return tag
    return ""


def _nums(value):
    return [int(x) for x in re.findall(r"\d+", value or "")]


def last_release_tag():
    """Самый свежий релизный тег (v7, v6 … — нумерация простая, по числу релизов)."""
    tags = [t for t in git("tag", "--list", "v[0-9]*", "--sort=-v:refname").splitlines() if t]
    numbers = [_flat_number(t) for t in tags]
    numbers = [n for n in numbers if n]
    return ("v%d" % max(numbers)) if numbers else ""


def _flat_number(value):
    """Номер релиза из тега или VERSION: v7 → 7, '7' → 7, старое 4.2.5 → None."""
    text = (value or "").strip().lstrip("vV")
    return int(text) if text.isdigit() else None


def release_numbers():
    """Все номера релизов, которые видно в репозитории (теги вида v7)."""
    tags = git("tag", "--list", "v[0-9]*").splitlines()
    return [n for n in (_flat_number(t) for t in tags) if n]


def next_version(base, last_tag=""):
    """
    Версия следующего релиза — просто счётчик: сколько релизов выпущено, такой и номер.

    Первый релиз — v1, третий — v3, и так далее: каждый релиз ровно +1, без
    пропусков. Берём максимум из того, что реально выпущено (теги vN) и что
    записано в VERSION, и прибавляем единицу. Если сборка упала, тег не создался,
    и номер не сгорает — следующий релиз получит тот же.
    """
    numbers = [n for n in (_flat_number(base), _flat_number(last_tag)) if n]
    numbers += release_numbers()
    return str(max(numbers) + 1 if numbers else 1)


def collect_commits(prev, limit_if_no_prev=40):
    """Список (sha, subject, date) в порядке от новых к старым."""
    args = ["log", "--no-merges", "--pretty=format:%h%x1f%s%x1f%ad",
            "--date=short"]
    if prev:
        args.append("%s..HEAD" % prev)
        args.append("--max-count=200")
    else:
        args.append("--max-count=%d" % limit_if_no_prev)

    raw = git(*args)
    commits = []
    for line in raw.splitlines():
        parts = line.split("\x1f")
        if len(parts) < 2:
            continue
        sha = parts[0].strip()
        subject = parts[1].strip()
        date = parts[2].strip() if len(parts) > 2 else ""
        if not sha or not subject:
            continue
        if subject.lower().startswith("merge "):
            continue
        commits.append((sha, subject, date))
    return commits


def clean_subject(subject):
    """Убирает технический префикс вида «fix: » и делает первую букву заглавной."""
    text = subject
    if ":" in text:
        head, _, tail = text.partition(":")
        if head.strip().lower() in PREFIXES and tail.strip():
            text = tail.strip()
    text = text.strip()
    if text and text[0].islower():
        text = text[0].upper() + text[1:]
    return text


def categorize(subject):
    """Сначала смотрим на префикс коммита, потом на слова в самом тексте."""
    low = subject.lower()
    head = low.partition(":")[0].strip()

    for title, keys in CATEGORIES:
        for key in keys:
            if key and (head == key or head.startswith(key)):
                return title

    for title, keys in CATEGORIES:
        for key in keys:
            if key and key in low:
                return title
    return "Прочее"


def commit_url(repo, sha):
    return "https://github.com/%s/commit/%s" % (repo, sha)


def build_notes(version, prev, commits, repo, branch, sha):
    lines = []
    if commits:
        if prev:
            lines.append("Изменений с прошлого релиза (`%s`): **%d**." % (prev, len(commits)))
        else:
            lines.append("Изменений: **%d** (первый релиз с автосборкой)." % len(commits))
    else:
        lines.append("Код не менялся — это пересборка версии `%s`." % version)
    lines.append("")

    grouped = {}
    order = []
    for sha_c, subject, date in commits:
        cat = categorize(subject)
        if cat not in grouped:
            grouped[cat] = []
            order.append(cat)
        grouped[cat].append((sha_c, subject, date))

    for cat_title, _ in CATEGORIES:
        if cat_title not in grouped:
            continue
        lines.append("### %s" % cat_title)
        lines.append("")
        for sha_c, subject, date in grouped[cat_title]:
            item = "- %s — [%s](%s)" % (clean_subject(subject), sha_c,
                                        commit_url(repo, sha_c))
            if date:
                item += " (%s)" % date
            lines.append(item)
        lines.append("")

    lines += [
        "### Как установить",
        "",
        "1. Скачайте **HaswellProxy-Setup.msi** в разделе «Assets» ниже и запустите его.",
        "2. Установка идёт в `C:\Program Files\HaswellProxy`, ярлык появляется в «Пуск».",
        "3. Удалить — как любую программу: «Программы и компоненты» → HaswellProxy → Удалить.",
        "",
        "Нужна программа без установки (флешка, чужой компьютер)? Возьмите",
        "**HaswellProxy-portable.zip**: распаковать и запустить `HaswellProxy.exe`.",
        "Python не нужен ни в одном из вариантов.",
        "",
        "---",
        "",
        "Ветка `%s`, коммит [%s](%s)."
        % (branch or "main", sha, commit_url(repo, sha)),
    ]
    return "\n".join(lines).rstrip() + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", help="версия целиком, перебивает VERSION + номер сборки")
    parser.add_argument("--build-number", default="", help="номер сборки (run number)")
    parser.add_argument("--out", default="release_notes.md")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", ""))
    parser.add_argument("--write-version", action="store_true",
                        help="записать вычисленную версию в VERSION (её покажет программа)")
    parser.add_argument("--github-output", action="store_true",
                        help="записать tag/version/title в $GITHUB_OUTPUT")
    args = parser.parse_args()

    if not args.repo:
        parser.error("нужен --repo или переменная GITHUB_REPOSITORY")

    last_tag = last_release_tag()
    if args.version:
        version = args.version.strip().lstrip("v")
    else:
        version = next_version(read_version(), last_tag)

    tag = "v%s" % version
    prev = previous_tag(tag)
    commits = collect_commits(prev)
    sha = git("rev-parse", "--short=7", "HEAD") or ""

    if getattr(args, "write_version", False):
        try:
            with open("VERSION", "w", encoding="utf-8") as f:
                f.write(version + "\n")
        except OSError:
            pass

    notes = build_notes(version, prev, commits, args.repo, args.branch, sha)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(notes)

    print("версия: %s" % version)
    print("тег:    %s" % tag)
    print("было:   %s" % (prev or "—"))
    print("до нас: %s" % (last_tag or "—"))
    print("коммитов в описании: %d" % len(commits))

    if args.github_output:
        out_path = os.environ.get("GITHUB_OUTPUT")
        if out_path:
            with open(out_path, "a", encoding="utf-8") as f:
                f.write("version=%s\n" % version)
                f.write("tag=%s\n" % tag)
                f.write("title=HaswellProxy v%s\n" % version)
                f.write("has_changes=%s\n" % ("true" if commits else "false"))


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    main()
