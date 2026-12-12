"""Validate editorial previews. No contract, identity, inventory or payment fields."""
from __future__ import annotations

import base64
from datetime import datetime
from zoneinfo import ZoneInfo
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
from threading import BoundedSemaphore

from fastapi import HTTPException
from PIL import Image, ImageOps, features

MAX_BODY = 10 * 1024 * 1024
MEDIA = "/property-community/media"
RESERVED = {"projects", "pages", "media", "events", "admin", "new"}
_FORMATS = {"jpeg": "JPEG", "png": "PNG", "webp": "WEBP"}
_ASSET_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.()-]{0,127}")
_ENCODER = BoundedSemaphore(1)
_TEXT = {"name": 100, "location": 140, "type": 80, "status": 80, "summary": 1600}
_SECTIONS = {"facts": (12, {"label": 60, "value": 140}),
             "risks": (8, {"title": 100, "detail": 600})}


def _invalid(reason="Check the property details."):
    raise HTTPException(422, reason)


def _fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        _invalid()


def _text(value, limit):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or re.search(r"[\x00-\x09\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]", value)):
        _invalid()
    return value.strip()


def _rows(items, limit):
    if not isinstance(items, list) or len(items) > limit:
        _invalid()
    return items


def validate_envelope(data):
    _fields(data, ("action", "slug", "revision", "publish", "profile"))
    slug = data["slug"]
    if (data["action"] != "savePage" or type(data["publish"]) is not bool
            or not isinstance(slug, str) or len(slug) > 64 or slug in RESERVED
            or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", slug)):
        _invalid("Choose a unique lowercase property ID using letters, numbers and single dashes.")
    revision = data["revision"]
    if revision is not None and (type(revision) is not int or revision < 0):
        _invalid()
    return slug


def _encode(source: str, budget: int) -> tuple[bytes, int]:
    prefix, _, encoded = source.partition(",")
    match = re.fullmatch("data:image/(jpeg|png|webp);base64", prefix)
    if not match or not encoded or len(encoded) > MAX_BODY:
        _invalid("Choose a JPEG, PNG or WebP image.")
    if not features.check("webp"):
        raise HTTPException(503, "The image encoder is unavailable.")
    try:
        raw = base64.b64decode(encoded, validate=True)
        with _ENCODER, Image.open(BytesIO(raw), formats=[_FORMATS[match[1]]]) as image:
            pixels = image.width * image.height
            if (image.width < 1 or image.height < 1 or max(image.size) > 8192 or
                    pixels > min(24_000_000, budget) or getattr(image, "n_frames", 1) != 1):
                _invalid("Choose smaller still photos. Each may be up to 24 MP, with 80 MP per save.")
            image.thumbnail((2400, 2400), Image.Resampling.LANCZOS)
            image = ImageOps.exif_transpose(image)
            mode = "RGBA" if "A" in image.getbands() or "transparency" in image.info else "RGB"
            clean = image.convert(mode)
            clean.info.clear()
            out = BytesIO()
            clean.save(out, "WEBP", quality=85, method=4)
            return out.getvalue(), pixels
    except (OSError, ValueError, TypeError, EOFError, SyntaxError, OverflowError, Image.DecompressionBombError):
        _invalid("The image could not be read. Choose a valid JPEG, PNG or WebP.")


def _local_asset(src: str, slug: str, root: Path | None):
    prefix = f"assets/properties/{slug}/"
    if not src.startswith(prefix) or len(src) > 512:
        _invalid("Choose an image from this property's folder.")
    parts = src[len(prefix):].split("/")
    if (any(not _ASSET_PART.fullmatch(p) or ".." in p or p.endswith((" ", ".")) for p in parts)
            or not re.search(r"\.(?:jpe?g|webp|png)$", parts[-1], re.I)):
        _invalid("Choose a safe local JPEG, PNG or WebP path.")
    if root is not None:
        path = root.joinpath(slug, *parts)
        if path.resolve() != path or not path.is_file():
            _invalid("That image is not in this property's published folder.")


def prepare(slug: str, value: dict, asset_root: Path | None):
    """Return a normalized profile, fresh encoded images and all referenced media digests."""
    _fields(value, [*_TEXT, *_SECTIONS, "gallery"])
    profile = {k: _text(value[k], limit) for k, limit in _TEXT.items()}
    for section, (limit, fields) in _SECTIONS.items():
        profile[section] = []
        for row in _rows(value[section], limit):
            _fields(row, fields)
            profile[section].append({k: _text(row[k], n) for k, n in fields.items()})
    profile["gallery"] = []
    new, references = {}, set()
    remaining = 80_000_000
    for photo in _rows(value["gallery"], 12):
        _fields(photo, ("src", "title", "alt", "kind"))
        src = photo["src"]
        if not isinstance(src, str) or photo["kind"] not in ("Site photo", "Design rendering"):
            _invalid()
        item = dict(title=_text(photo["title"], 100), alt=_text(photo["alt"], 240), kind=photo["kind"])
        if src.startswith("data:"):
            output, pixels = _encode(src, remaining)
            remaining -= pixels
            digest = sha256(output).hexdigest()
            src = f"{MEDIA}/{slug}/{digest}.webp"
            new[digest] = output
            references.add(digest)
        elif match := re.fullmatch(rf"{MEDIA}/{slug}/([0-9a-f]{{64}})\.webp", src):
            references.add(match[1])
        else:
            _local_asset(src, slug, asset_root)
        profile["gallery"].append(dict(item, src=src))
    return profile, new, references


def public_profile(slug, profile, published_at):
    tag = "solslot" + slug.replace("-", "_")
    if len(tag) > 64:
        tag = tag[:51] + "_" + sha256(slug.encode()).hexdigest()[:12]
    image = ""
    if profile["gallery"]:
        image = "https://solslot.com/" + profile["gallery"][0]["src"].lstrip("/")
    when = datetime.fromisoformat(published_at).astimezone(ZoneInfo("America/Chicago"))
    return dict(profile, updated=f"{when:%b} {when.day}, {when.year}", progressCollectionId=slug,
                discussionTag=tag,
                share=dict(title=profile["name"], description=profile["summary"][:240], image=image))
