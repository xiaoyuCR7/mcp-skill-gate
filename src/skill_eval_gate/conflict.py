"""Cross-skill and cross-tool trigger overlap / collision detector."""

from __future__ import annotations

import math
import re
from collections import Counter

from skill_eval_gate.models import Collision, Finding, Severity, SkillSpec, ToolSpec

TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "can",
    "do",
    "does",
    "for",
    "from",
    "get",
    "help",
    "helps",
    "if",
    "in",
    "into",
    "is",
    "it",
    "its",
    "may",
    "no",
    "not",
    "of",
    "on",
    "or",
    "only",
    "skill",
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
    "when",
    "with",
    "without",
    "you",
    "your",
}


def tokenize(text: str) -> list[str]:
    """Normalize text into lowercase domain tokens suitable for overlap detection."""
    spaced = CAMEL_SPLIT_RE.sub(r"\1 \2", text)
    raw_tokens = TOKEN_SPLIT_RE.split(spaced.lower())
    return [tok for tok in raw_tokens if len(tok) >= 2 and tok not in STOPWORDS]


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


def detect_collisions(
    skills: list[SkillSpec],
    tools: list[ToolSpec],
    *,
    moderate_jaccard: float = 0.28,
    high_jaccard: float = 0.45,
    moderate_cosine: float = 0.35,
    high_cosine: float = 0.55,
) -> tuple[list[Collision], list[Finding]]:
    """Detect pairwise trigger description collisions across skills and tools."""
    entries: list[tuple[str, str, str, list[str]]] = []
    for skill in skills:
        tokens = tokenize(f"{skill.name} {skill.description}")
        entries.append(("skill", skill.name, skill.path, tokens))
    for tool in tools:
        tokens = tokenize(f"{tool.name} {tool.description}")
        entries.append(("tool", tool.name, tool.path, tokens))

    if len(entries) < 2:
        return [], []

    tfidf_vecs = _compute_tfidf_vectors([entry[3] for entry in entries])
    collisions: list[Collision] = []
    findings: list[Finding] = []

    for i in range(len(entries)):
        kind_a, name_a, path_a, tok_list_a = entries[i]
        set_a = set(tok_list_a)
        for j in range(i + 1, len(entries)):
            kind_b, name_b, path_b, tok_list_b = entries[j]
            # Skip exact same name & path duplicates (handled by duplicate rules).
            if kind_a == kind_b and name_a == name_b and path_a == path_b:
                continue
            set_b = set(tok_list_b)
            shared = sorted(set_a & set_b)
            if len(shared) < 2:
                continue

            jacc = jaccard_similarity(set_a, set_b)
            cosine = _cosine_similarity(tfidf_vecs[i], tfidf_vecs[j])

            if jacc >= high_jaccard or cosine >= high_cosine:
                severity = Severity.ERROR
                rule_id = "COLLISION_HIGH"
            elif jacc >= moderate_jaccard or cosine >= moderate_cosine:
                severity = Severity.WARNING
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

    collisions.sort(key=lambda c: (c.severity.rank, c.tfidf_cosine, c.jaccard), reverse=True)
    return collisions, findings
