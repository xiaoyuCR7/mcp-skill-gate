"""Cross-skill and cross-tool trigger overlap / collision detector."""

from __future__ import annotations

import math
import re
from collections import Counter

from mcp_skill_gate.models import Collision, Finding, Severity, SkillSpec, ToolSpec

TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+")
_CJK_STOPWORDS = frozenset(
    {
        "用于",
        "不要",
        "这个",
        "可以",
        "进行",
        "使用",
        "处理",
        "以及",
        "或者",
        "如果",
        "支持",
        "帮助",
        "用户",
        "工具",
        "技能",
        "时候",
        "需要",
    }
)

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "array",
    "as",
    "at",
    "basic",
    "be",
    "boolean",
    "by",
    "can",
    "demo",
    "do",
    "does",
    "example",
    "for",
    "from",
    "get",
    "help",
    "helps",
    "if",
    "in",
    "integer",
    "into",
    "is",
    "it",
    "its",
    "may",
    "no",
    "not",
    "number",
    "object",
    "of",
    "on",
    "only",
    "or",
    "return",
    "returns",
    "simple",
    "skill",
    "string",
    "that",
    "the",
    "their",
    "this",
    "to",
    "tool",
    "use",
    "used",
    "user",
    "using",
    "value",
    "values",
    "when",
    "with",
    "without",
    "you",
    "your",
}


def tokenize(text: str) -> list[str]:
    """Normalize text into lowercase domain tokens (ASCII + CJK bigrams) for overlap detection."""
    spaced = CAMEL_SPLIT_RE.sub(r"\1 \2", text)
    raw_tokens = TOKEN_SPLIT_RE.split(spaced.lower())
    tokens = [
        tok for tok in raw_tokens if len(tok) >= 2 and not tok.isdigit() and tok not in STOPWORDS
    ]
    for run in _CJK_RUN_RE.findall(text):
        if len(run) >= 2:
            for i in range(len(run) - 1):
                bg = run[i : i + 2]
                if bg not in _CJK_STOPWORDS:
                    tokens.append(bg)
    return tokens


def jaccard_similarity(tokens_a: set[str], tokens_b: set[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    union = tokens_a | tokens_b
    return len(tokens_a & tokens_b) / len(union)


def _compute_tfidf_vectors(docs: list[list[str]]) -> list[dict[str, float]]:
    if not docs:
        return []
    n_docs = len(docs)
    df: Counter[str] = Counter()
    for tokens in docs:
        for tok in set(tokens):
            df[tok] += 1

    idf = {tok: math.log((n_docs + 1) / (freq + 1)) + 1.0 for tok, freq in df.items()}
    vectors: list[dict[str, float]] = []
    for tokens in docs:
        tf = Counter(tokens)
        vec = {tok: (count / len(tokens)) * idf[tok] for tok, count in tf.items()} if tokens else {}
        vectors.append(vec)
    return vectors


def _cosine_similarity(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    shared = set(vec_a) & set(vec_b)
    if not shared:
        return 0.0
    dot = sum(vec_a[k] * vec_b[k] for k in shared)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _scopes_compatible(
    kind_a: str,
    scope_a: str,
    kind_b: str,
    scope_b: str,
    *,
    cross_server: bool,
) -> bool:
    if cross_server:
        return True
    # Always compare skills against skills in the same root/package scope.
    if kind_a == "skill" and kind_b == "skill":
        return scope_a == scope_b or scope_a == "." or scope_b == "."
    # Tools compare only within the same server/package scope.
    if kind_a == "tool" and kind_b == "tool":
        return scope_a == scope_b
    # Skill-tool pairs compare when they share the same scope or sit at the repo root.
    return scope_a == scope_b or scope_a == "." or scope_b == "."


_CRUD_VERB_FAMILIES: dict[str, str] = {
    **{
        v: "read"
        for v in (
            "get",
            "list",
            "read",
            "fetch",
            "find",
            "search",
            "query",
            "show",
            "describe",
            "inspect",
            "view",
            "check",
            "count",
            "head",
            "stat",
        )
    },
    **{
        v: "create"
        for v in (
            "create",
            "add",
            "insert",
            "new",
            "post",
            "register",
            "open",
            "start",
            "init",
            "mkdir",
            "make",
            "generate",
        )
    },
    **{
        v: "update"
        for v in (
            "update",
            "edit",
            "modify",
            "patch",
            "set",
            "put",
            "rename",
            "move",
            "append",
            "replace",
            "upsert",
            "save",
            "write",
        )
    },
    **{
        v: "delete"
        for v in (
            "delete",
            "remove",
            "drop",
            "destroy",
            "purge",
            "wipe",
            "clear",
            "close",
            "cancel",
            "archive",
            "revoke",
            "stop",
            "kill",
            "unlink",
        )
    },
}


_OPPOSING_VERB_PAIRS: tuple[frozenset[str], ...] = tuple(
    frozenset(pair)
    for pair in (
        ("approve", "reject"),
        ("accept", "decline"),
        ("accept", "reject"),
        ("allow", "deny"),
        ("allow", "block"),
        ("grant", "revoke"),
        ("lock", "unlock"),
        ("open", "close"),
        ("connect", "disconnect"),
        ("subscribe", "unsubscribe"),
        ("publish", "unpublish"),
        ("show", "hide"),
        ("pause", "resume"),
        ("archive", "unarchive"),
        ("archive", "restore"),
        ("install", "uninstall"),
        ("import", "export"),
        ("encrypt", "decrypt"),
        ("encode", "decode"),
        ("like", "unlike"),
        ("follow", "unfollow"),
        ("pin", "unpin"),
        ("mute", "unmute"),
        ("enable", "disable"),
        ("activate", "deactivate"),
        ("mount", "unmount"),
        ("login", "logout"),
        ("attach", "detach"),
        ("bind", "unbind"),
        ("push", "pull"),
        ("upload", "download"),
        ("compress", "decompress"),
    )
)


def _name_tokens(name: str) -> list[str]:
    spaced = CAMEL_SPLIT_RE.sub(r"\1 \2", name)
    return [p for p in TOKEN_SPLIT_RE.split(spaced.lower()) if p]


def _leading_verb(name: str) -> str | None:
    parts = _name_tokens(name)
    return parts[0] if parts else None


def _leading_crud_family(name: str) -> str | None:
    verb = _leading_verb(name)
    return _CRUD_VERB_FAMILIES.get(verb) if verb else None


def _are_opposing_tool_verbs(name_a: str, name_b: str) -> bool:
    parts_a = _name_tokens(name_a)
    parts_b = _name_tokens(name_b)
    if not parts_a or not parts_b:
        return False
    verb_a = parts_a[0]
    verb_b = parts_b[0]
    if verb_a == verb_b and len(parts_a) >= 2 and len(parts_b) >= 2:
        verb_a = parts_a[1]
        verb_b = parts_b[1]
    if verb_a == verb_b:
        return False
    fam_a = _CRUD_VERB_FAMILIES.get(verb_a)
    fam_b = _CRUD_VERB_FAMILIES.get(verb_b)
    if fam_a is not None and fam_b is not None and fam_a != fam_b:
        return True
    pair = frozenset((verb_a, verb_b))
    return pair in _OPPOSING_VERB_PAIRS


def detect_collisions(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    moderate_jaccard: float = 0.28,
    high_jaccard: float = 0.45,
    moderate_cosine: float = 0.35,
    high_cosine: float = 0.55,
    cross_server: bool = False,
) -> tuple[list[Collision], list[Finding]]:
    """Detect pairwise trigger description collisions scoped by server/package root.

    Uses an inverted index over normalized tokens to score only candidate pairs
    sharing at least two distinct tokens, keeping results mathematically identical
    to an exhaustive pairwise scan while avoiding O(N^2) work on sparse catalogs.

    By default, tools belonging to different standalone servers (e.g. separate
    packages or example scripts) are not compared against each other. Pass
    `cross_server=True` to opt into monorepo-wide cross-server collision checks.
    """
    entries: list[tuple[str, str, str, str, list[str], set[str]]] = []
    for skill in skills:
        tokens = tokenize(f"{skill.name} {skill.description}")
        desc_tokens = set(tokenize(skill.description))
        entries.append(("skill", skill.name, skill.path, skill.scope or ".", tokens, desc_tokens))
    for tool in tools:
        tokens = tokenize(f"{tool.name} {tool.description}")
        desc_tokens = set(tokenize(tool.description))
        entries.append(("tool", tool.name, tool.path, tool.scope or ".", tokens, desc_tokens))

    if len(entries) < 2:
        return [], []

    token_sets = [set(entry[4]) for entry in entries]
    desc_token_sets = [entry[5] for entry in entries]
    tfidf_vecs = _compute_tfidf_vectors([entry[4] for entry in entries])
    norms = [math.sqrt(sum(v * v for v in vec.values())) for vec in tfidf_vecs]

    # Inverted index: token -> sorted list of entry indices containing that token.
    inverted: dict[str, list[int]] = {}
    for idx, tok_set in enumerate(token_sets):
        for tok in tok_set:
            inverted.setdefault(tok, []).append(idx)

    # Count shared distinct tokens per candidate pair (i < j).
    shared_counts: dict[tuple[int, int], int] = {}
    for postings in inverted.values():
        if len(postings) < 2:
            continue
        for pos_a in range(len(postings)):
            i = postings[pos_a]
            kind_a, name_a, path_a, scope_a, _, _ = entries[i]
            for pos_b in range(pos_a + 1, len(postings)):
                j = postings[pos_b]
                kind_b, name_b, path_b, scope_b, _, _ = entries[j]
                if kind_a == kind_b and name_a == name_b and path_a == path_b:
                    continue
                if not _scopes_compatible(
                    kind_a, scope_a, kind_b, scope_b, cross_server=cross_server
                ):
                    continue
                pair = (i, j)
                shared_counts[pair] = shared_counts.get(pair, 0) + 1

    collisions: list[Collision] = []
    findings: list[Finding] = []

    for i, j in sorted(shared_counts):
        if shared_counts[(i, j)] < 2:
            continue
        kind_a, name_a, path_a, _, _, _ = entries[i]
        kind_b, name_b, path_b, _, _, _ = entries[j]
        if kind_a == "tool" and kind_b == "tool":
            if _are_opposing_tool_verbs(name_a, name_b):
                if jaccard_similarity(desc_token_sets[i], desc_token_sets[j]) < 0.85:
                    continue
        if (kind_a, name_a, path_a) > (kind_b, name_b, path_b):
            kind_a, name_a, path_a, kind_b, name_b, path_b = (
                kind_b,
                name_b,
                path_b,
                kind_a,
                name_a,
                path_a,
            )
        set_a = token_sets[i]
        set_b = token_sets[j]
        shared = sorted(set_a & set_b)
        jacc = jaccard_similarity(set_a, set_b)
        norm_a = norms[i]
        norm_b = norms[j]
        if norm_a == 0.0 or norm_b == 0.0:
            cosine = 0.0
        else:
            vec_a = tfidf_vecs[i]
            vec_b = tfidf_vecs[j]
            if len(vec_a) > len(vec_b):
                vec_a, vec_b = vec_b, vec_a
            dot = sum(val * vec_b.get(tok, 0.0) for tok, val in vec_a.items())
            cosine = dot / (norm_a * norm_b)

        if jacc >= high_jaccard or cosine >= high_cosine:
            severity = Severity.WARNING
            rule_id = "COLLISION_HIGH"
        elif jacc >= moderate_jaccard or cosine >= moderate_cosine:
            severity = Severity.INFO
            rule_id = "COLLISION_MODERATE"
        else:
            continue

        pair_kind = f"{kind_a}-{kind_b}"
        collisions.append(
            Collision(
                kind=pair_kind,
                left_name=name_a,
                right_name=name_b,
                left_path=path_a,
                right_path=path_b,
                jaccard=jacc,
                tfidf_cosine=cosine,
                shared_tokens=shared[:10],
                severity=severity,
            )
        )
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                category="conflict",
                message=(
                    f"Trigger overlap ({pair_kind}) between `{name_a}` and `{name_b}` "
                    f"(jaccard={jacc:.2f}, tfidf_cosine={cosine:.2f}, "
                    f"shared: {', '.join(shared[:6])})."
                ),
                path=path_a,
                target=f"{name_a} <-> {name_b}",
                suggestion=(
                    "Differentiate trigger descriptions and add explicit negative boundaries."
                ),
                metadata={
                    "pair_kind": pair_kind,
                    "other_path": path_b,
                    "jaccard": round(jacc, 4),
                    "tfidf_cosine": round(cosine, 4),
                    "shared_tokens": shared[:10],
                },
            )
        )

    collisions.sort(
        key=lambda c: (
            -c.severity.rank,
            -c.tfidf_cosine,
            -c.jaccard,
            c.left_name,
            c.right_name,
            c.left_path,
            c.right_path,
        )
    )
    return collisions, findings
