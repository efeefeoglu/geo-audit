"""Offline exact BPE tokenization and context-window token budget classification."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import functools
import gzip
import hashlib
from pathlib import Path
from typing import Literal

import tiktoken

BPE_ENCODING_NAME = "cl100k_base"
_CL100K_SHA256 = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"
_CL100K_PAT_STR = (
    r"""'(?i:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+"""
    r"""| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s"""
)
_CL100K_SPECIAL_TOKENS = {
    "<|endoftext|>": 100257,
    "<|fim_prefix|>": 100258,
    "<|fim_middle|>": 100259,
    "<|fim_suffix|>": 100260,
    "<|endofprompt|>": 100276,
}
_VOCAB_PATH = Path(__file__).resolve().parent / "data" / "cl100k_base.tiktoken.gz"

TokenBudgetTier = Literal["compact", "standard", "large", "oversized"]


@functools.lru_cache(maxsize=1)
def get_bpe_encoding() -> tiktoken.Encoding:
    """Load the bundled cl100k_base BPE vocabulary completely offline."""
    with gzip.open(_VOCAB_PATH, "rb") as fh:
        raw = fh.read()

    digest = hashlib.sha256(raw).hexdigest()
    if digest != _CL100K_SHA256:
        raise RuntimeError(
            f"Bundled {BPE_ENCODING_NAME} vocabulary failed integrity check "
            f"(expected {_CL100K_SHA256}, got {digest})"
        )

    mergeable_ranks: dict[bytes, int] = {}
    for line in raw.splitlines():
        if not line:
            continue
        token_b64, rank = line.split()
        mergeable_ranks[base64.b64decode(token_b64)] = int(rank)

    return tiktoken.Encoding(
        name=BPE_ENCODING_NAME,
        pat_str=_CL100K_PAT_STR,
        mergeable_ranks=mergeable_ranks,
        special_tokens=_CL100K_SPECIAL_TOKENS,
    )


def count_bpe_tokens(text: str) -> int:
    """Return exact cl100k_base BPE token count for text without network I/O."""
    if not text or not text.strip():
        return 0
    encoding = get_bpe_encoding()
    return len(encoding.encode(text, disallowed_special=()))


def classify_token_budget_tier(token_count: int, budget: int) -> TokenBudgetTier:
    """Classify a file's token count against its configured context-window budget."""
    if budget <= 0:
        return "oversized" if token_count > 0 else "compact"
    if token_count > budget:
        return "oversized"
    ratio = token_count / budget
    if ratio <= 0.25:
        return "compact"
    if ratio <= 0.75:
        return "standard"
    return "large"


@dataclass(frozen=True)
class TokenBudgetAssessment:
    """Structured token count and budget tier assessment for an llms.txt file."""

    estimated_tokens: int
    required_tokens: int
    optional_tokens: int
    token_budget_tier: TokenBudgetTier
    exceeds_token_budget: bool
    token_count_truncated: bool
    warning: str | None = None


def evaluate_token_budget(
    full_text: str,
    *,
    budget: int,
    required_text: str | None = None,
    optional_text: str | None = None,
    truncated: bool = False,
    byte_length: int | None = None,
) -> TokenBudgetAssessment:
    """Compute required/optional token counts, classify budget tier, and format warnings."""
    estimated_tokens = count_bpe_tokens(full_text)
    if required_text is None and optional_text is None:
        required_tokens = estimated_tokens
        optional_tokens = 0
    else:
        required_tokens = count_bpe_tokens(required_text or "")
        optional_tokens = count_bpe_tokens(optional_text or "")

    token_budget_tier = classify_token_budget_tier(required_tokens, budget)
    exceeds_token_budget = required_tokens > budget

    warning: str | None = None
    if truncated:
        if exceeds_token_budget:
            if optional_tokens > 0:
                warning = (
                    f"At least {required_tokens:,} required tokens counted before response truncation "
                    f"({BPE_ENCODING_NAME}; at least {optional_tokens:,} optional), exceeding recommended "
                    f"budget ({budget:,} tokens)"
                )
            else:
                warning = (
                    f"At least {required_tokens:,} tokens counted before response truncation "
                    f"({BPE_ENCODING_NAME}), exceeding recommended budget ({budget:,} tokens)"
                )
        else:
            size_note = f"; full response size is {byte_length:,} bytes" if byte_length is not None else ""
            warning = (
                f"At least {estimated_tokens:,} tokens counted before response truncation "
                f"({BPE_ENCODING_NAME}){size_note}"
            )
    elif exceeds_token_budget:
        if optional_tokens > 0:
            warning = (
                f"Exact required token count ({required_tokens:,}, {BPE_ENCODING_NAME}; "
                f"{optional_tokens:,} optional) exceeds recommended budget ({budget:,} tokens)"
            )
        else:
            warning = (
                f"Exact token count ({required_tokens:,}, {BPE_ENCODING_NAME}) exceeds recommended budget "
                f"({budget:,} tokens)"
            )

    return TokenBudgetAssessment(
        estimated_tokens=estimated_tokens,
        required_tokens=required_tokens,
        optional_tokens=optional_tokens,
        token_budget_tier=token_budget_tier,
        exceeds_token_budget=exceeds_token_budget,
        token_count_truncated=truncated,
        warning=warning,
    )
